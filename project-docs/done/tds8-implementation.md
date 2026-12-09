# TDS 8.0 (SQL Server 2022/2025 strict encryption) implementation tracking

Tracks the implementation of the phased plan in `project-docs/done/sql-server-2025-tds-8.md`. That document is the design source of truth; this document records what has actually been built, what was verified, and what remains.

Implementation started on branch `feature/modern-dotnet` at commit `e59023c`, with a baseline of 25 passing tests in `TDSProtocolTests`. The branch was raised for review against `master` as [pull request #1](https://github.com/mamift/TDSProxy/pull/1) on 2026-12-09; outstanding work is listed under Next tasks.

## Phase status

- [x] **Phase 0 — Verify the wire facts (spike).** Completed on 2026-12-08 against a dockerised SQL Server 2025 CU11 instance (`17.0.5065.9`, `network.forcestrict=1`) with Microsoft ODBC Driver 18.7 (`sqlcmd -N s`), using a throwaway TLS-terminating logging proxy. The capture corrected two assumptions: strict clients send `ENCRYPTION = NotSupported (0x02)`, not `0x04`, and ODBC 18.7 sends LOGIN7 `TDSVersion = 0x74000004`, not `0x08000000`. It also exposed a `LOGINACK` endianness/length bug in the token parser. Full table in `project-docs/done/sql-server-2025-tds-8.md` (Phase 0 results).
- [x] **Phase 1 — Separate transport from protocol.** TLS construction for the client leg moved out of the `TDSConnection` constructor into the handshake path, the first byte is inspected non-destructively before choosing a handshake mode, and the client-facing stream is chosen per mode.
- [x] **Phase 2 — Accept strict clients (client leg).** A TLS ClientHello as the first byte now drives a TLS-first handshake with ALPN `tds/8.0`, PRELOGIN and LOGIN7 are read from inside the TLS stream, and the server leg remains plaintext TDS 7.x.
- [x] **Phase 3 — Talk strict to the server (server leg).** Completed on 2026-12-08. Listener settings `serverEncryption` (`optional` | `mandatory` | `strict`), `serverTrustCertificate` and `serverHostNameInCertificate`; a TLS client on the server leg with ALPN `tds/8.0` for `strict` and the tunnelled 7.x handshake for `mandatory`; a mode-aware PRELOGIN response check; and the LOGIN7 clamp is only applied to non-strict server legs. Verified end to end against the dockerised strict SQL Server 2025 instance for `sqlcmd -N s`, `-N m` and `-N o`, plus negative certificate-validation runs.
- [x] **Phase 4 — Normalize TDS version handling.** `TdsVersionLevel` / `TdsVersions` map the LOGIN7 version DWORD to a semantic level so that both `0x74000004` and `0x08000000` take the 7.4 structural paths. All raw comparisons in `TDSLogin7Message`, `TDSDoneToken` and `TDSMessageToken` were replaced, and the short `0x7200000` literal in `TDSMessageToken` was corrected.
- [x] **Phase 5 — Config, tests, docs.** Completed on 2026-12-08. Unit tests cover the version normalisation, strict PRELOGIN parsing, a captured strict LOGIN7 round-trip, a captured strict server PRELOGIN response, a captured `LOGINACK`, the packet adapter in both directions and the listener settings. `requireClientTds8` rejects 7.x clients and strict clients that did not negotiate ALPN. `TDSConnectionIntegrationTests` drives a real `TDSListener` with hand-written strict and 7.x clients plus fake strict/mandatory servers. `SqlServer2025IntegrationTests` and `SqlServer2022RegressionTests` cover both server generations with Testcontainers, including MARS over the strict and mandatory server legs. Both documents describe the client- and server-leg behaviour.
- [x] **Testcontainers integration suite.** `SqlServer2025IntegrationTests` starts SQL Server 2025 CU11, `SqlServer2022RegressionTests` starts SQL Server 2022 (`2022-latest`) and `SqlServer2022ForceEncryptionTests` starts a second SQL Server 2022 with `Force Encryption = Yes`, all with Testcontainers.MsSql, a generated certificate and `mssql.conf`, then runs real connections through a real listener. All three classes share `SqlServerIntegrationHarness`.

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
- LOGIN7 is clamped with `TdsVersions.ClampTo74`: a strict client's `0x08000000` is rewritten to `0x74000004` before re-serialization and forwarding. A raw `>= MaxTdsVersion` comparison would not have caught `0x08000000`; the semantic clamp does. The clamp is skipped when the server leg is strict, because that server speaks TDS 8.0 itself.
- `ForwardInsideToOutside` sends a TLS `close_notify` (`SslStream.ShutdownAsync`) before the TCP FIN when the client leg is strict: strict clients treat a bare FIN without `close_notify` as a truncated TLS stream. The TDS 7.x path keeps its existing `Flush` + socket shutdown, because its `SslStream` rides on the packet adapter rather than the socket.

### Deliberate deviations from the plan text

- Phase 2 says not to force `Encryption = NotSupported` on the 7.x server leg for strict clients. While the server leg was plaintext (Phases 2-3) the value had to be forced; Phase 3 replaced the hardcoded value with the mode-aware rewrite described below.
- Phase 4 says to make the version clamp mode-aware. The clamp now uses the semantic level (`TdsVersions.ClampTo74`), and Phase 3 made the decision depend on the **server** leg's mode: `strict` server legs receive the client's announced version unchanged. See the deferred notes in `project-docs/done/sql-server-2025-tds-8.md`.

## Phase 3: server-leg transport (2026-12-08)

### Settings (`src/TDSProxy/Configuration`)

- New `ServerEncryptionMode` (`optional`, `mandatory`, `strict`) and three listener attributes: `serverEncryption`, `serverTrustCertificate`, `serverHostNameInCertificate`.
- The `serverEncryption` value is stored as a string (`ListenerElement.ServerEncryptionName`) and parsed case-insensitively into `ServerEncryptionMode`. `System.Configuration`'s own enum conversion matched names case-sensitively, so the documented lower-case spelling failed to round-trip; the XSD enforces `optional`/`mandatory`/`strict`.
- `serverTrustCertificate="true"` disables certificate validation (self-signed servers); otherwise validation uses the platform trust store against `serverHostNameInCertificate`, falling back to the configured `forwardToHost`.

### Server leg (`src/TDSProxy/TDSConnection.cs`)

- `StartServerTransportAsync` runs after PRELOGIN has been read from the client and before it is forwarded. In `strict` mode it wraps `_insideStream` in an `SslStream` and authenticates as a TLS client with ALPN `tds/8.0`, so PRELOGIN, LOGIN7 and everything after travel inside TLS.
- `mandatory` mode starts after the server's PRELOGIN response: `StartTunnelledServerTlsHandshakeAsync` creates a `TdsTlsPacketStream` in the opposite direction (writes `PreLogin` packets, reads `TabularResult` packets) and authenticates with the 7.x tunnelled handshake. It runs **concurrently** with the client-leg handshake, because otherwise the server would wait for the proxy's ClientHello while the client waits for the proxy's ServerHello.
- `InsideTdsStream` returns `_insideSSL` when present and `_insideStream` otherwise; every post-handshake read/write (PRELOGIN, LOGIN7, login response, forwarding, MARS) goes through it. `ShutdownInsideTlsAsync` sends the server-leg `close_notify` before the socket shutdown.
- PRELOGIN is mode-aware: the forwarded `Encryption` is `NotSupported` for `optional`/`strict` and `On` for `mandatory`. The response check accepts `On`/`Required` for `mandatory`, ignores the option for `strict` (TLS already protects the leg), and keeps the old "server requires encryption" rejection for `optional`.
- The LOGIN7 `ClampTo74` is skipped for a strict server leg, whose TDS 8.0 server takes the client's version as announced.

### Packet adapter (`src/TDSProxy/TdsTlsPacketStream.cs`)

- The nested `TdsSslHandshakeAdapter` was lifted into its own class, shared by both legs, with an explicit `Wrapping` switch. It no longer overrides the APM methods; `Stream`'s `TaskToApm` bridge covers `ReadAsync`/`WriteAsync` (the old hand-rolled `IAsyncResult` relied on `Task.AsyncWaitHandle`, which throws on modern .NET).
- Read accepts either packet type (`PreLogin` or `TabularResult`), so it unwraps 7.x client handshakes and TDS 8.0 server responses alike, and a single TLS record may span several TDS packets.
- Live testing exposed an asymmetry: ODBC Driver 18.7 tunnels the ClientHello but sends its Finished and all later records as **raw TLS**. The adapter now switches itself to raw mode as soon as the peer sends a non-TDS record, and the client-leg server disables TLS resumption (`AllowTlsResume = false`) so it emits no session ticket while still wrapping. Without this, the proxy's wrapped login response reached the client's TLS engine as a TDS packet and `sqlcmd` aborted with `wrong version number`.

### Tests

- New `src/TDSProxyTests` project (MSTest, `InternalsVisibleTo` from `TDSProxy`): adapter write wrapping, reads for both packet types, partial reads spanning packets, non-wrapping pass-through, the raw-record switch, a real TLS 1.3 handshake through packet-wrapping adapters on both sides, and a configuration round-trip of the new listener attributes.
- `src/TDSProxy.sln` now contains the test project.

## Testcontainers integration suite (2026-12-08)

### Container and certificate

- New `src/TDSProxyTests/SqlServer2025IntegrationTests.cs` uses the official `Testcontainers.MsSql` module (4.17.0) with `mcr.microsoft.com/mssql/server:2025-CU11-ubuntu-24.04`. The container is started once per test class in `[ClassInitialize]` and disposed in `[ClassCleanup]`; Testcontainers also manages a resource reaper for abandoned containers.
- The class generates one self-signed RSA certificate and uses it for both ends: the proxy presents it on the client leg, and its PEM certificate/key are copied into `/var/opt/mssql/certs/` for SQL Server. The files are mapped with the container's `mssql` UID/GID (10001), and an `mssql.conf` is mapped to `/var/opt/mssql/mssql.conf` with `forceencryption = 0` plus `tlscert`/`tlskey`.
- Keeping `forceencryption = 0` is deliberate: SQL Server still accepts TDS 8.0 strict because a certificate is configured, while also accepting a plaintext PRELOGIN from the proxy's `optional` server leg. That lets one container cover strict, plaintext and classic TLS server legs without a second image.
- `sqlcmd` readiness and SQL logins use the `sa` account, but the proxy refuses `sa` before calling an authenticator, so the test creates `tdsproxy_test` with `CHECK_POLICY = OFF` after startup and connects through the proxy with that login.

### Tests

- `TestStrictClientThroughStrictServerLeg`: Microsoft.Data.SqlClient `Encrypt=Strict` -> proxy strict client leg -> proxy `serverEncryption=strict` -> SQL Server TDS 8.0.
- `TestStrictClientThroughPlaintextServerLeg`: the same strict client -> `serverEncryption=optional`, which also exercises the strict LOGIN7 clamp and a plaintext TDS 7.x server leg.
- `TestTds7ClientThroughMandatoryServerLeg`: SqlClient `Encrypt=Mandatory` -> proxy 7.x client leg -> proxy `serverEncryption=mandatory` -> SQL Server's tunnelled TLS handshake.
- `TestMarsThroughStrictServerLeg`: `Encrypt=Strict` with `MultipleActiveResultSets=True` through a strict client leg and a `serverEncryption=strict` server leg, holding two readers open at once so the forwarded SMP packets must stay intact inside both TLS sessions.
- Each test captures the proxy's log4net output for the connection and asserts the server leg actually took the expected path: `Established TDS 8.0 strict TLS session with server` for `strict`, `Established TDS 7.x TLS session with server` for `mandatory`, and neither for `optional`. This prevents a regression that silently falls back to plaintext against a server which happens to accept it.
- Strict SqlClient ignores `TrustServerCertificate` and always validates the certificate, so the tests pin the generated certificate with `ServerCertificate=<temp file>` instead. The same property is used for all three modes so the tests stay comparable.
- The test project has its own `log4net.config` (console, Debug) so a failure prints the proxy's handshake log in the MSTest output.

### Supporting changes

- `TDSListener` gained an internal constructor that accepts an `X509Certificate2`, bypassing the certificate-store lookup, and a `LocalEndPoint` property. Tests bind port 0 and read the assigned port back.
- `TDSListener.AcceptConnection` now returns quietly when the listener has been stopped and guards the re-arm `BeginAcceptTcpClient` against `ObjectDisposedException`/`InvalidOperationException`. Without this, disposing a listener after a test raised an asynchronous fatal log from a background accept callback.
- `AuthenticatorCollection` gained a public `Add(AuthenticatorElement)` so configuration can be built in code, which is what the integration tests do.

## Phase 5 remainder and TDS 7.x regression (2026-12-08)

### `requireClientTds8`

- New listener attribute `requireClientTds8` (in `ListenerElement` and the XSD, default `false`). When true, `TDSConnection.StartClientHandshake` drops any client whose first byte is not `0x16`, and `StartStrictTlsHandshakeAsync` drops a strict client that completed the handshake without negotiating ALPN `tds/8.0`. Rejections are logged with `requireClientTds8 is set` so a failed client is easy to diagnose.
- The two container tests prove both directions against real SqlClient: `Encrypt=Strict` succeeds with `requireClientTds8="true"`, and `Encrypt=Optional` is rejected with a `SqlException` before PRELOGIN.
- The ALPN path is also tested with a hand-written client that offers no ALPN; the proxy closes the connection after the handshake, which the client observes as `AuthenticationException` or an I/O error.
- While testing the rejection, a pre-existing leak surfaced: `TDSConnection.Dispose` never closed `_outsideClient`, so a connection rejected before any TLS object existed left the client waiting for a response forever. It now closes the outside client (and socket) explicitly.

### Docker-free integration suite

- `src/TDSProxyTests/TDSConnectionIntegrationTests.cs` drives a real `TDSListener` with hand-written TDS clients and fake servers:
  - `TestStrictClientStartsWithTlsAndSkipsPreloginHandshake`: TLS-first client with ALPN, asserting the strict path log line, the forwarded PRELOGIN `ENCRYPTION=NotSupported` and the LOGIN7 clamp to `0x74000004`.
  - `TestTds7ClientTunnelsTlsAfterPrelogin`: cleartext PRELOGIN, tunnelled TLS, LOGIN7 and LOGINACK; asserts the strict path was not selected.
  - `TestStrictServerLegStartsWithTls`: fake SQL Server that accepts TLS before PRELOGIN with ALPN `tds/8.0` and asserts the proxy's strict server leg completed it.
  - `TestMandatoryServerLegStartsTlsAfterPrelogin`: fake 7.x server that answers `ENCRYPTION=On` and upgrades to tunnelled TLS; asserts the proxy sent `On` and completed the handshake.
  - `TestRequireClientTds8RejectsTds7Client` and `TestRequireClientTds8RejectsStrictClientWithoutAlpn`: cover the new setting without a container.
- The fake server uses the real `TdsTlsPacketStream` for its tunnelled handshake, so both directions of the adapter are exercised by a live TLS session.

### SQL Server 2022 regression pass

- `src/TDSProxyTests/SqlServer2022RegressionTests.cs` starts `mcr.microsoft.com/mssql/server:2022-latest` (image built 2026-10-22) with the same certificate and `mssql.conf` (`forceencryption = 0`) as the 2025 class. SQL Server 2022 has no TDS 8.0 strict mode, so it is the 7.x reference server.
- Scenarios: `Encrypt=Optional` through a plaintext server leg (the default mode), `Encrypt=Mandatory` through a plaintext server leg (client-leg TLS only), `Encrypt=Mandatory` with `serverEncryption="mandatory"` (both legs TLS), `Encrypt=Strict` through a plaintext server leg (a TDS 8.0 client reaching a 7.x server, including the LOGIN7 clamp), and MARS through the mandatory server leg.
- The shared resources were extracted so both versions use the same code: `SqlServerIntegrationHarness` (container, certificate, listener and login assertions), `TestCertificate` and `LogCapture`. The 2025 class keeps only its container image and test methods.

### MARS over the strict server leg (2026-12-08)

- `SqlServer2025IntegrationTests.TestMarsThroughStrictServerLeg` adds the case that was still open after Phase 5: Microsoft.Data.SqlClient with `Encrypt=Strict` and `MultipleActiveResultSets=True` through `serverEncryption="strict"`. Because both legs are TLS, this covers MARS from a strict client as well as through a TDS 8.0 server leg.
- The harness opens two readers at the same time (`SELECT 1` and `SELECT 2`) and reads a row from each; without MARS the second command throws. MARS switches the connection to SMP framing, which the forwarding loop already recognised and passed through opaquely, so no proxy code change was required.

### Force Encryption and ODBC 18.7 coverage (2026-12-08)

- `SqlServer2022ForceEncryptionTests` starts a third Testcontainers SQL Server 2022 with `forceencryption = 1` in its `mssql.conf` and covers `serverEncryption="mandatory"` against a server that refuses plaintext, with Microsoft.Data.SqlClient and with `sqlcmd -N m` (ODBC Driver 18.7). A third test asserts that `serverEncryption="optional"` is rejected by that server, which proves the configuration really forces encryption instead of the mandatory tests passing against a permissive server.
- The server answers `PRELOGIN ENCRYPTION = On` because the proxy asks for encryption; `Required` is what the server sends to a client that did not ask. The proxy's mandatory leg accepts either value. Acceptance of `Required` is covered by `TDSConnectionIntegrationTests.TestMandatoryServerLegAcceptsRequiredEncryption` against a fake server, and a new debug log line records the accepted value so the branch is visible in the proxy log.
- `SqlServerIntegrationHarness` gained `AssertOdbcLoginAsync`, which runs the container's `sqlcmd -C -N m -Q ...` against the proxy bound on the test host, reached through `host.docker.internal` (`host-gateway`). The 2022 regression class runs it against a plaintext server leg, the forced-encryption class against the mandatory server leg, and the 2025 class against the mandatory and strict legs (the latter without `-C`, see below).
- No proxy logic change was needed for force encryption beyond the response logging; the tunnelled handshake path was already shared. The ODBC tests exercise the raw-Finished adapter switch from a driver other than Microsoft.Data.SqlClient, in both directions of the 7.x handshake.

### ODBC 18.7 strict mode (2026-12-08)

- `SqlServer2025IntegrationTests.TestOdbcStrictClientThroughStrictServerLeg` runs the container's `sqlcmd -N s` against the proxy on the test host, with a strict client leg and `serverEncryption="strict"`. This is the ODBC counterpart of the Microsoft.Data.SqlClient strict tests and exercises TDS 8.0 certificate validation in the driver.
- ODBC 18.7 ignores `-C` (`TrustServerCertificate`) in strict mode: the first attempt failed with `certificate verify failed:self-signed certificate`. `SqlServerIntegrationHarness` therefore appends the generated proxy certificate to `/etc/ssl/certs/ca-certificates.crt` inside the container after startup, using `ReadFileAsync` and `CopyAsync`. No root shell is needed because the Docker daemon performs the copy.
- `TestCertificate` now adds subject alternative names for `tdsproxy.test`, `localhost`, `host.docker.internal` and `127.0.0.1`, so the strict driver also accepts the hostname used by the tests. `AssertOdbcLoginAsync` passes `-C` only for the 7.x modes; the strict tests rely on the installed trust anchor.
- `SqlServer2025IntegrationTests.TestOdbcStrictClientThroughPlaintextServerLeg` repeats the strict login with `serverEncryption="optional"`, covering ODBC 18.7's strict client leg against a plaintext 7.x server leg.

## Two-leg TLS benchmark (2026-12-08)

- New `src/TDSProxyBenchmarks` console project and a first recorded result in [tds8-tls-2026-12-08.md](../benchmarks/tds8-tls-2026-12-08.md). The host starts SQL Server 2025 CU11 with Testcontainers, starts the proxy in its own process, and drives one client process per scenario/workload so proxy CPU is measured without the benchmark or Docker in the same process. Logging is captured only while the connection is established and disabled before the measured window.
- Two complete runs in opposite scenario orders measured `plaintext`, `tds7-client`, `strict-client`, `tds7-server`, `strict-server`, `tds7-both`, `strict-both`, `direct-plaintext` and `direct-strict` for download, upload, `SELECT 1` latency and connection setup.
- Result: two TLS legs cost about 40% of download throughput (133.1 -> 80.4 MiB/s), 31% of upload throughput (171.3 -> 118.5 MiB/s), 11% of `SELECT 1` latency (732 -> 811 us) and 5% of connection setup (95.5 -> 100.5 ms), with 53% more proxy CPU per MiB downloaded (18.00 -> 27.50 ms/MiB). The server leg is the expensive one: client-only TLS costs 6-9% of download throughput and about 1% of connect time, while server-only TLS costs 30-33% of download throughput and 3-5% of connect time.
- Strict on both legs is within 3.2% of 7.x TLS on both legs for download, 0.3% for upload, 0.2% for ping and 1.6% for connect, and within 0.1% for download CPU. The recommendation is to keep `serverEncryption="optional"` as the default; strict is performance-neutral when policy requires both legs encrypted.
- The benchmark's README documents the scenarios, workloads and caveats. The first two full reports and the 4096-byte packet-size sensitivity run live under the git-ignored `scratch/tds8-benchmark/`; the durable numbers are in the benchmark document.

## Concurrent-client scalability benchmark (2026-12-08)

- `src/TDSProxyBenchmarks` gained `--concurrency LIST`: each level is measured by a client process that opens that many connections, releases every measured iteration through a shared gate and reports aggregate bytes, operations, client CPU and pooled latency. The host derives per-client throughput, scaling, efficiency and proxy CPU in cores. `--round-summary median` selects the median round, the level order rotates each round, and the warmup runs 60 sequential then 80 concurrent connections.
- [tds8-scalability-2026-12-08.md](../benchmarks/tds8-scalability-2026-12-08.md) records three runs against SQL Server 2025 CU11: a 5-round ping confirmation, a 3-round connect run and a 3-round download/upload/ping run, all at concurrency 1, 2, 4 and 8.
- Result: 4.04-4.32x at eight OLTP clients (direct 4.06-4.10x), 4,965-5,270 qps, 81-86% of direct-plaintext (92% of direct-strict for `strict-both`), with p50 rising from 0.73-0.81 ms to 1.35-1.51 ms. TLS mode stays within 6% at eight clients. Connection setup scales 2.6-3.1x because SQL Server login dominates. Bulk download and upload are capped by the 2-vCPU SQL Server container (direct strict scales 2.2x versus 7.1x for direct plaintext); the proxy stays near 2.3-2.7 cores for download and 0.3-1.0 for upload.
- No proxy logic change was required; the harness and the report are the deliverables.

## Verification

- `dotnet build src/TDSProxy.sln` — succeeds with 0 warnings.
- `dotnet run -c Release --project src/TDSProxyBenchmarks -- --iterations 5 --rounds 3 --pings 500 --connections 20 --output ...` — two complete runs with opposite scenario orders, plus a 4096-byte packet-size sensitivity run; the SQL Server container was reaped after each run. The reports are `scratch/tds8-benchmark/final-8000-ascending.md`, `final-8000-reversed.md` and `sensitivity-4096.md` (git-ignored); the durable numbers are in the benchmark document above.
- `dotnet build src/TDSProxyBenchmarks/TDSProxyBenchmarks.csproj -c Release` — 0 warnings after the concurrency changes. Three scalability runs (ping, connect and download/upload/ping) completed with `docker ps` empty afterwards; their reports are under the git-ignored `scratch/tds8-benchmark/`, with the durable numbers in [tds8-scalability-2026-12-08.md](../benchmarks/tds8-scalability-2026-12-08.md).
- `dotnet test src/TDSProxy.sln` — 74 tests pass: 41 in `TDSProtocolTests` (version levels, strict PRELOGIN/LOGIN7/`LOGINACK` fixtures, `ClampTo74`), 33 in `TDSProxyTests` (adapter wrapping/unwrapping in both directions, partial reads spanning packets, the raw-record switch, a real TLS 1.3 handshake over the packet adapters, the listener configuration round-trip, the Docker-free handshake suite including the `Required` acceptance, `requireClientTds8`, 9 SQL Server 2025 tests, 6 SQL Server 2022 regression tests and 3 force-encryption tests).
- `dotnet test ... --filter FullyQualifiedName~SqlServer2022RegressionTests` — 6/6 pass in about 9 seconds from a warm image; the 2025 class passes 9/9 in about 11 seconds; the forced 2022 class passes 3/3 in about 11 seconds. `docker ps` is empty afterwards, so all three Testcontainers instances are reaped.
- Live, against the dockerised strict SQL Server 2025 CU11 (`17.0.5065.9`, `network.forcestrict=1`) and the proxy built from this branch: `sqlcmd -N s`, `-N m` and `-N o` all logged in through the proxy (`SELECT CONCAT('ok:', DB_NAME())` returned `ok:master` for all three). The server-leg log shows `Established TDS 8.0 strict TLS session with server ... using Tls13, cipher suite TLS_AES_256_GCM_SHA384, ALPN 'tds/8.0'`.
- Certificate validation, against the same instance: with `serverTrustCertificate="false"`, `serverHostNameInCertificate="tds8-sql"` and the test CA exposed via `SSL_CERT_FILE`, the strict login succeeds; with `serverHostNameInCertificate="bogus.example"` it fails; with no CA it fails with `RemoteCertificateNameMismatch, RemoteCertificateChainErrors`. The proxy logs the failure from `AuthenticateWithServerAsync` before dropping the client connection.
- Phase 0 spike results (nine captured scenarios, tampered `ENCRYPTION`/`TDSVersion` probes) still stand; the probe scripts and captures live under `scratch/tds8-probe/` and are not committed.
- MARS is covered through the 7.x mandatory server leg and through the TDS 8.0 strict server leg with a strict client. `serverEncryption="mandatory"` is covered against a server with `Force Encryption = Yes` (both drivers) and against a normal server, including the `optional`-leg rejection.
- The integration suite requires a working Docker daemon and pulls three SQL Server containers per run (about 30-35 seconds per class from warm images, several minutes cold). It runs as part of `dotnet test src/TDSProxy.sln`; there is no opt-in test category yet.

## Next tasks

1. [x] Add a concurrent-client scalability benchmark - done; see [tds8-scalability-2026-12-08.md](../benchmarks/tds8-scalability-2026-12-08.md).
2. Add a TLS 1.2-only server scenario, since SQL Server 2025 tested TLS 1.3 by default and older servers may negotiate 1.2 for the tunnelled handshake.
3. Separate proxy CPU from .NET runtime overhead with an EventPipe or native measurement, and measure SQL Server's TLS CPU alongside the proxy's for the server-leg scenarios.
4. Repeat the concurrency sweep with 16-32 clients on a larger Docker VM (or a native SQL Server) to find the proxy's knee.
