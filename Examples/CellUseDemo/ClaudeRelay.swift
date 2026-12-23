import Foundation
import AVFoundation
import Speech
import UIKit

// Claude relay transport (interface swap): replaces the OpenAI WebRTC
// session with the Muse relay (voice-control-app/relay). Screen frames go
// up as JPEG, speech is transcribed on-device and sent as text, and Muse's
// instructions come back by polling. Touch execution, pairing, UI, name
// and icon stay exactly as upstream Skydive.
enum ClaudeRelay {
    static var baseURL: String {
        (UserDefaults.standard.string(forKey: "claude.relayURL") ?? "")
            .trimmingCharacters(in: .whitespaces)
    }
    static var pairCode: String {
        UserDefaults.standard.string(forKey: "claude.pairCode") ?? ""
    }
    static var configured: Bool {
        !baseURL.isEmpty && !pairCode.isEmpty && URL(string: baseURL) != nil
    }
}

final class ClaudeRelayClient {
    let sessionID = UUID().uuidString
    private var stopped = false

    private func request(_ path: String, method: String = "POST",
                         body: [String: Any]? = nil) async throws -> [String: Any] {
        guard let url = URL(string: ClaudeRelay.baseURL + path) else {
            throw GlideError("Relay URL is invalid. Check Settings.")
        }
        var req = URLRequest(url: url, timeoutInterval: 20)
        req.httpMethod = method
        req.setValue(ClaudeRelay.pairCode, forHTTPHeaderField: "X-Pair-Code")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let body { req.httpBody = try JSONSerialization.data(withJSONObject: body) }
        let (data, response) = try await URLSession.shared.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            throw GlideError(status == 401
                ? "Relay rejected the pair code. Check Settings."
                : "Relay error \(status).")
        }
        return (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }

    func start(screenWidth: Int, screenHeight: Int) async throws {
        _ = try await request("/api/session/\(sessionID)/start", body: [
            "device": UIDevice.current.name,
            "screen": ["width": screenWidth, "height": screenHeight],
        ])
    }

    func sendFrame(jpeg: Data, width: Int, height: Int) async {
        guard !stopped else { return }
        _ = try? await request("/api/session/\(sessionID)/frame", body: [
            "jpegBase64": jpeg.base64EncodedString(),
            "frameW": width, "frameH": height,
        ])
    }

    func sendTranscript(_ text: String) async {
        guard !stopped, !text.isEmpty else { return }
        _ = try? await request("/api/session/\(sessionID)/transcript",
                               body: ["text": text])
    }

    func pollInstructions() async -> [[String: Any]] {
        guard !stopped,
              let result = try? await request(
                "/api/session/\(sessionID)/instructions", method: "GET")
        else { return [] }
        return result["instructions"] as? [[String: Any]] ?? []
    }

    func stop() {
        stopped = true
        Task { _ = try? await request("/api/session/\(sessionID)/stop", body: [:]) }
    }
}

// On-device speech-to-text for relay mode (raw audio never leaves the phone).
@MainActor
final class RelaySpeech {
    private let engine = AVAudioEngine()
    private let recognizer = SFSpeechRecognizer(locale: Locale(identifier: "zh-CN"))
    private var task: SFSpeechRecognitionTask?
    private var request: SFSpeechAudioBufferRecognitionRequest?
    var onTranscript: ((String) -> Void)?

    func start() {
        SFSpeechRecognizer.requestAuthorization { [weak self] status in
            guard status == .authorized else { return }
            Task { @MainActor in self?.begin() }
        }
    }

    private func begin() {
        guard let recognizer, recognizer.isAvailable else { return }
        let req = SFSpeechAudioBufferRecognitionRequest()
        req.shouldReportPartialResults = true
        request = req
        let input = engine.inputNode
        let format = input.outputFormat(forBus: 0)
        input.removeTap(onBus: 0)
        input.installTap(onBus: 0, bufferSize: 1024, format: format) { buffer, _ in
            req.append(buffer)
        }
        engine.prepare()
        try? engine.start()
        task = recognizer.recognitionTask(with: req) { [weak self] result, error in
            guard let self else { return }
            if let result {
                let text = result.bestTranscription.formattedString
                Task { @MainActor in self.onTranscript?(text) }
                if result.isFinal { Task { @MainActor in self.restart() } }
            }
            if error != nil { Task { @MainActor in self.restart() } }
        }
    }

    private func restart() {
        task?.cancel(); task = nil
        request?.endAudio(); request = nil
        engine.inputNode.removeTap(onBus: 0)
        if engine.isRunning { engine.stop() }
        begin()
    }

    func stop() {
        task?.cancel(); task = nil
        request?.endAudio(); request = nil
        engine.inputNode.removeTap(onBus: 0)
        if engine.isRunning { engine.stop() }
    }
}
