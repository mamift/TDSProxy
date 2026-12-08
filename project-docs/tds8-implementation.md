# TDS 8.0 (SQL Server 2022/2025 strict encryption) implementation tracking

Tracks the implementation of the phased plan in `docs/sql-server-2025-tds-8.md`. That document is the design source of truth; this document records what has actually been built, what was verified, and what remains.

Implementation started on branch `feature/modern-dotnet` at commit `e59023c`, with a baseline of 25 passing tests in `TDSProtocolTests`.

## Phase status

- [ ] **Phase 0 — Verify the wire facts (spike).** Needs a live SQL Server 2025 instance with `Force Strict Encryption = Yes` and a packet capture. Not possible in this environment: no live SQL Server is available. The third-party-sourced wire details (LOGIN7 `TDSVersion = 0x08000000`, strict PRELOGIN `ENCRYPTION = 0x04`, whether clients require ALPN echo) are implemented defensively so that each is a small change if a capture proves it wrong.
- [x] **Phase 1 — Separate transport from protocol.** TLS construction for the client leg moved out of the `TDSConnection` constructor into the handshake path, the first byte is inspected non-destructively before choosing a handshake mode, and the client-facing stream is chosen per mode.
- [x] **Phase 2 — Accept strict clients (client leg).** A TLS ClientHello as the first byte now drives a TLS-first handshake with ALPN `tds/8.0`, PRELOGIN and LOGIN7 are read from inside the TLS stream, and the server leg remains plaintext TDS 7.x.
- [ ] **Phase 3 — Talk strict to the server (server leg).** Not started. Requires `serverEncryption = optional | mandatory | strict` listener settings, a TLS client on the server leg with certificate validation, and the mode-aware `Encryption = Required` check in `ReadPreLoginResponseFromServer`.
- [x] **Phase 4 — Normalize TDS version handling.** `TdsVersionLevel` / `TdsVersions` map the LOGIN7 version DWORD to a semantic level so that both `0x74000004` and `0x08000000` take the 7.4 structural paths. All raw comparisons in `TDSLogin7Message`, `TDSDoneToken` and `TDSMessageToken` were replaced, and the short `0x7200000` literal in `TDSMessageToken` was corrected.
- [ ] **Phase 5 — Config, tests, docs.** Partially done: unit tests for the version normalisation, strict PRELOGIN parsing and strict LOGIN7 round-tripping are in place, `EncryptionEnum.Strict = 0x04` exists for diagnostics, and `docs/sql-server-version-support.md` / `docs/sql-server-2025-tds-8.md` now describe the client-leg behaviour. Fake strict server/client integration tests, listener configuration (`requireClientTds8`, `serverEncryption`) and a live smoke test are still outstanding.

## What changed in this session

### Protocol layer (`src/TDSProtocol`)

- New `TdsVersionLevel.cs`: the semantic levels `Unknown`, `Tds70` to `Tds74` and `Tds80`, plus `TdsVersions.LevelOf(uint)`, `TdsVersions.IsAtLeast72(uint)` and `TdsVersions.IsAtLeast74(uint)`. `LevelOf` deliberately maps `0x08000000` (TDS 8.0) to a level at or above `Tds74`, because TDS 8.0 changes only the transport; the LOGIN7 and token layouts are the 7.4 ones.
- `TDSLogin7Message`: `InterpretPayload` and `GeneratePayload` now switch on the semantic level instead of raw `>= 0x72000000` / `>= 0x74000000` comparisons. This is what stops a strict client's LOGIN7 from being re-serialized as a TDS 7.0 message with the `FeatureExt` block dropped.
- `TDSDoneToken` and `TDSMessageToken`: same treatment. `TDSMessageToken` previously used `0x7200000` (one hex digit short) in its length calculations while using `0x72000000` for the value width. No real TDS version falls between those two values, so the old code did not actually mis-align; the literals are nonetheless unified now.
- `TDSPreLoginMessage.EncryptionEnum` gained `Strict = 0x04` for diagnostics. The value is not used for control flow.

### Proxy layer (`src/TDSProxy`)

- The client-leg `TdsSslHandshakeAdapter` and `SslStream` are no longer built in the constructor. The constructor only wraps the socket in a `NetworkStream`; whichever handshake path is selected creates the TLS objects it needs.
- `TDSConnection.ProcessConnection` first peeks one byte from the socket (`SocketFlags.Peek`, so nothing is consumed). `0x16` means a TLS ClientHello in front of everything, i.e. TDS 8.0 strict; the proxy then performs the TLS server handshake with ALPN `tds/8.0`, logs the negotiated ALPN and TLS version, and reads PRELOGIN from inside TLS. Anything else keeps the existing TDS 7.x flow byte-for-byte, including the 10-second budget on the first read.
- Strict PRELOGIN handling skips the "client must send ENCRYPTION" requirement and the `NotSupported` to `Required` retort, since encryption is implicit. The PRELOGIN forwarded to the server leg is still forced to `Encryption = NotSupported`, because Phase 2 keeps that leg plaintext.
- The PRELOGIN response is written inside the client's TLS stream for strict clients; for 7.x clients it is still written to the plaintext stream before the tunnelled handshake, exactly as before.
- The proxy answers strict clients with `ENCRYPTION = Strict (0x04)` in the PRELOGIN response. In strict mode the field is documented as ignored, so this is informational; if a capture shows a client rejecting `0x04`, `ProcessAndForwardPreLoginResponse` is the single place to change.
- `MaxTdsVersion` clamping is intentionally unchanged: a strict client's `0x08000000` is clamped to `0x74000004` before LOGIN7 is re-serialized and forwarded, which is correct while the server leg is TDS 7.x. Phase 3 must revisit this.
- `ForwardInsideToOutside` sends a TLS `close_notify` (`SslStream.ShutdownAsync`) before the TCP FIN when the client leg is strict: strict clients treat a bare FIN without `close_notify` as a truncated TLS stream. The TDS 7.x path keeps its existing `Flush` + socket shutdown, because its `SslStream` rides on the packet adapter rather than the socket.

### Deliberate deviations from the plan text

- Phase 2 says not to force `Encryption = NotSupported` on the 7.x server leg for strict clients. This implementation still forces it, because the server leg is plaintext TDS 7.x until Phase 3: forwarding `0x04` there could make a 7.x server try to negotiate TLS on a leg that cannot do it. The rewrite goes away with the server-leg transport mode.
- Phase 4 says to make the `MaxTdsVersion` clamp mode-aware. That is deferred to Phase 3 because the relevant mode is the **server** leg's, not the client's; a strict client talking to a 7.x server must still be clamped. See the deferred notes in `docs/sql-server-2025-tds-8.md`.

## Verification

- `dotnet test src/TDSProtocolTests/TDSProtocolTests.csproj` — all 37 tests pass (the three new test methods are `TdsVersionLevelTests.TestLevelOf` with eight `DataRow` cases plus two layout assertions, `TDSLogin7MessageTests.TestTds80Login7RoundTripKeepsFeatureExt` and `TDSPreLoginMessageTests.TestTds80StrictEncryptionRoundTrip`). The round-trip test fails against the pre-fix code (the `FeatureExt` block came back null), which is the regression guard for the strict LOGIN7 bug.
- `dotnet build src/TDSProxy.sln` — solution builds.
- A throwaway .NET probe (not checked in) confirmed the runtime mechanics the strict path relies on: `Socket.ReceiveAsync(..., SocketFlags.Peek, ct)` leaves the ClientHello unconsumed so a subsequent `SslStream` handshake sees it, ALPN `tds/8.0` negotiates on both ends, TDS-like data flows inside the session, and `SslStream.ShutdownAsync` completes the close. This is not a test of `TDSConnection` itself.
- No live-server test was possible. The 7.x path is unchanged by construction (the discriminator peek is non-destructive and the handshake code below it is untouched), but a regression pass against a real SQL Server 7.x/7.4 instance is still recommended.

## Next tasks

1. Run Phase 0 against a real SQL Server 2025 strict instance and record the actual first bytes, ALPN behaviour and PRELOGIN `ENCRYPTION` value; adjust the strict path accordingly.
2. Phase 3: the server leg transport abstraction (`serverEncryption`, TLS client with certificate validation, mode-aware prelogin response checks).
3. Phase 5: listener configuration (`requireClientTds8`), fake strict client/server integration tests, and the `docs/sql-server-version-support.md` update.
