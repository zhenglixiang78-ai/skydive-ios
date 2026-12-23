# Skydive + Muse relay (interface swap)

Upstream: JuanQuenga/skydive-ios v0.30.0 build 76 (Apache-2.0, see LICENSE/NOTICE).
Name, icon, UI, pairing and touch execution are unchanged. Only the cloud
interface changed: OpenAI WebRTC session -> Muse relay
(voice-control-app/relay, HTTP + pair code).

## Changed files
- `Examples/CellUseDemo/ClaudeRelay.swift` (new): relay client
  (start/frame/transcript/instructions/stop) + on-device speech-to-text.
- `Examples/CellUseDemo/GlideLive.swift`: when relay is configured,
  `connect()` runs `relayConnect()` instead of WebRTC. Frames upload as
  JPEG (~2.5fps), transcript uploads as text, polled instructions are
  translated into the same `computer.commands` events upstream produced,
  so `receive()` and the whole touch path are untouched.
- `Examples/CellUseDemo/GlideAccount.swift`: relay mode needs no ChatGPT
  sign-in (`signedIn` true when relay configured).
- `Examples/CellUseDemo/GlideHome.swift`: Settings gains "Claude relay"
  section (Relay URL + Pair code). Clear both to return to ChatGPT.
- `Config/Info.plist`: speech-recognition usage string; mic string neutral.

## Honest differences vs upstream
- Transport is HTTP polling, not WebRTC: latency is seconds, not realtime
  voice. Speech is transcribed on-device (zh-CN); raw audio stays on phone.
- No spoken replies from Muse yet (text notes only, via relay instructions
  of kind done/askUser are currently mapped to inspect/no-op).
- Relay must be deployed (Render) with PAIR_CODE set; not deployed yet.

## Build blockers (unchanged from upstream)
- Needs Xcode 27 + Rust + bootstrap scripts to fetch DeviceHub artifacts;
  not run here, Swift not compiled in this environment.
- Embedded tunnel needs Network Extensions entitlement (paid team);
  free signing cannot provide it. LocalDevVPN loopback alternative was
  explored in voice-control-app/docs/loopback-touch.md.
- Install only with user approval.
