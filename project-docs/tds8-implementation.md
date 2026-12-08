# TDS 8.0 (SQL Server 2022/2025 strict encryption) implementation tracking

Tracks the implementation of the phased plan in `docs/sql-server-2025-tds-8.md`. That document is the design source of truth; this document records what has actually been built, what was verified, and what remains.

Implementation started on branch `feature/modern-dotnet` at commit `e59023c`, with a baseline of 25 passing tests in `TDSProtocolTests`.

## Phase status

- [x] **Phase 0 — Verify the wire facts (spike).** Completed on 2026-12-08 against a dockerised SQL Server 2025 CU11 instance (`17.0.5065.9`, `network.forcestrict=1`) with Microsoft ODBC Driver 18.7 (`sqlcmd -N s`), using a throwaway TLS-terminating logging proxy. The capture corrected two assumptions: strict clients send `ENCRYPTION = NotSupported (0x02)`, not `0x04`, and ODBC 18.7 sends LOGIN7 `TDSVersion = 0x74000004`, not `0x08000000`. It also exposed a `LOGINACK` endianness/length bug in the token parser. Full table in `docs/sql-server-2025-tds-8.md` (Phase 0 results).
- [x] **Phase 1 — Separate transport from protocol.** TLS construction for the client leg moved out of the `TDSConnection` constructor into the handshake path, the first byte is inspected non-destructively before choosing a handshake mode, and the client-facing stream is chosen per mode.
- [x] **Phase 2 — Accept strict clients (client leg).** A TLS ClientHello as the first byte now drives a TLS-first handshake with ALPN `tds/8.0`, PRELOGIN and LOGIN7 are read from inside the TLS stream, and the server leg remains plaintext TDS 7.x.
- [ ] **Phase 3 — Talk strict to the server (server leg).** Not started. Requires `serverEncryption = optional | mandatory | strict` listener settings, a TLS client on the server leg with certificate validation, and the mode-aware `Encryption = Required` check in `ReadPreLoginResponseFromServer`.
- [x] **Phase 4 — Normalize TDS version handling.** `TdsVersionLevel` / `TdsVersions` map the LOGIN7 version DWORD to a semantic level so that both `0x74000004` and `0x08000000` take the 7.4 structural paths. All raw comparisons in `TDSLogin7Message`, `TDSDoneToken` and `TDSMessageToken` were replaced, and the short `0x7200000` literal in `TDSMessageToken` was corrected.
- [ ] **Phase 5 — Config, tests, docs.** Partially done: unit tests cover the version normalisation, strict PRELOGIN parsing, a captured strict LOGIN7 round-trip, a captured strict server PRELOGIN response and a captured `LOGINACK`. `EncryptionEnum.Strict = 0x04` exists for diagnostics, and both docs describe the client-leg behaviour. Fake strict server/client integration tests, listener configuration (`requireClientTds8`, `serverEncryption`) and a live smoke test through the actual proxy are still outstanding.

## What changed in this session

### Protocol layer (`src/TDSProtocol`)

- New `TdsVersionLevel.cs`: the semantic levels `Unknown`, `Tds70` to `Tds74` and `Tds80`, plus `TdsVersions.LevelOf(uint)`, `TdsVersions.IsAtLeast72(uint)`, `TdsVersions.IsAtLeast74(uint)` and `TdsVersions.ClampTo74(uint)`. `LevelOf` deliberately maps `0x08000000` (TDS 8.0) to a level at or above `Tds74`, because TDS 8.0 changes only the transport; the LOGIN7 and token layouts are the 7.4 ones.
- `TDSLogin7Message`: `InterpretPayload` and `GeneratePayload` now switch on the semantic level instead of raw `>= 0x72000000` / `>= 0x74000000` comparisons. This is what stops a strict client's LOGIN7 from being re-serialized as a TDS 7.0 message with the `FeatureExt` block dropped.
- `TDSDoneToken` and `TDSMessageToken`: same treatment. `TDSMessageToken` previously used `0x7200000` (one hex digit short) in its length calculations while using `0x72000000` for the value width. No real TDS version falls between those two values, so the old code did not actually mis-align; the literals are nonetheless unified now.
- `TDSPreLoginMessage.EncryptionEnum` gained `Strict = 0x04` for diagnostics. The value is not used for control flow; Phase 0 showed the strict client and SQL Server both use `NotSupported` (0x02).
- `TDSLoginAckToken`: `TDSVersion` is a big-endian DWORD on the wire; the parser read and wrote it little-endian, and `Length` counted `ProgName` characters instead of UTF-16 bytes. Both are fixed and covered by `TDSLoginAckTokenTests` using a token captured from SQL Server 2025. This bug would have rejected a real login response: after `LOGINACK` the parser used a 32-byte token length, not 54, and mis-seeked the following `ENVCHANGE`/`FEATUREEXTACK` tokens.

### Proxy layer (`src/TDSProxy`)

- The client-leg `TdsSslHandshakeAdapter` and `SslStream` are no longer built in the constructor. The constructor only wraps the socket in a `NetworkStream`; whichever handshake path is selected creates the TLS objects it needs.
- `TDSConnection.ProcessConnection` first peeks one byte from the socket (`SocketFlags.Peek`, so nothing is consumed). `0x16` means a TLS ClientHello in front of everything, i.e. TDS 8.0 strict; the proxy then performs the TLS server handshake with ALPN `tds/8.0`, logs the negotiated ALPN and TLS version, and reads PRELOGIN from inside TLS. Anything else keeps the existing TDS 7.x flow byte-for-byte, including the 10-second budget on the first read.
- Strict PRELOGIN handling skips the "client must send ENCRYPTION" requirement and the `NotSupported` to `Required` retort, since encryption is implicit. The PRELOGIN forwarded to the server leg is still forced to `Encryption = NotSupported`, because Phase 2 keeps that leg plaintext.
- The PRELOGIN response is written inside the client's TLS stream for strict clients; for 7.x clients it is still written to the plaintext stream before the tunnelled handshake, exactly as before.
- The proxy answers strict clients with `ENCRYPTION = NotSupported (0x02)` in the PRELOGIN response, matching what SQL Server 2025 sends. Phase 0 showed ODBC Driver 18.7 fails with `Encryption not supported on SQL Server` when the response is `0x04`, so `NotSupported` is required, not merely informational.
- LOGIN7 is clamped with `TdsVersions.ClampTo74`: a strict client's `0x08000000` is rewritten to `0x74000004` before re-serialization and forwarding, which is correct while the server leg is TDS 7.x. A raw `>= MaxTdsVersion` comparison would not have caught `0x08000000`; the semantic clamp does. Phase 3 must revisit this for a strict server leg.
- `ForwardInsideToOutside` sends a TLS `close_notify` (`SslStream.ShutdownAsync`) before the TCP FIN when the client leg is strict: strict clients treat a bare FIN without `close_notify` as a truncated TLS stream. The TDS 7.x path keeps its existing `Flush` + socket shutdown, because its `SslStream` rides on the packet adapter rather than the socket.

### Deliberate deviations from the plan text

- Phase 2 says not to force `Encryption = NotSupported` on the 7.x server leg for strict clients. This implementation still forces it, because the server leg is plaintext TDS 7.x until Phase 3: forwarding `0x04` there could make a 7.x server try to negotiate TLS on a leg that cannot do it. The rewrite goes away with the server-leg transport mode.
- Phase 4 says to make the version clamp mode-aware. The clamp now uses the semantic level (`TdsVersions.ClampTo74`), so a strict client's `0x08000000` is actually rewritten; choosing whether to clamp at all still depends on the **server** leg's mode, not the client's, so that decision remains deferred to Phase 3. See the deferred notes in `docs/sql-server-2025-tds-8.md`.

## Verification

- `dotnet test src/TDSProtocolTests/TDSProtocolTests.csproj` — all 41 tests pass. New coverage: `TdsVersionLevelTests.TestLevelOf` (eight `DataRow` cases), `TestTds80UsesTds74Layouts`, `TestTds73BIsNotAtLeast74` and `TestClampTo74`; `TDSLogin7MessageTests.TestTds80Login7RoundTripKeepsFeatureExt`; `TDSPreLoginMessageTests.TestTds80StrictClientPreLoginCapture`, `TestTds80StrictServerPreLoginResponseCapture` and the unknown-encryption round-trip; `TDSLoginAckTokenTests.TestCapturedLoginAckRoundTrip`. The strict LOGIN7 round-trip and the `LOGINACK` fixture both fail against the pre-fix code.
- `dotnet build src/TDSProxy.sln` — succeeds with 0 warnings.
- Phase 0 live spike: a dockerised SQL Server 2025 CU11 instance (`17.0.5065.9`, `network.forcestrict=1`) accepted `sqlcmd -N s` logins directly and through a throwaway TLS-terminating logging proxy. Nine scenarios captured the handshake, PRELOGIN, LOGIN7 and `LOGINACK`, and probed tampered `ENCRYPTION` and `TDSVersion` values. The probe and captures live under `scratch/tds8-probe/` and are not committed; committed fixtures are the hex payloads in the tests above.
- The earlier .NET probe confirmed the runtime mechanics the strict path relies on: `Socket.ReceiveAsync(..., SocketFlags.Peek, ct)` leaves the ClientHello unconsumed, ALPN `tds/8.0` negotiates, data flows inside TLS, and `SslStream.ShutdownAsync` closes cleanly.
- Not yet tested: the actual `TDSProxy` process against a live strict server/client pair. The 7.x path remains unchanged by construction (non-destructive peek, untouched handshake code below), but a regression pass against a real 7.x instance is still recommended.

## Next tasks

1. Phase 3: the server-leg transport abstraction (`serverEncryption`, TLS client with certificate validation, mode-aware prelogin response checks), now using the confirmed `tds/8.0` ALPN and `NotSupported` PRELOGIN behaviour.
2. Run the actual proxy end to end against the dockerised strict instance (client leg `sqlcmd -N s`, server leg still plaintext) and add the fake strict server/client integration tests.
3. Phase 5: listener configuration (`requireClientTds8`, `serverEncryption`), certificate/hostname settings, and the remaining docs updates.
