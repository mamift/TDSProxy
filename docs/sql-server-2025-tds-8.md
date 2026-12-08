# SQL Server 2025 compatibility and the TDS 8.0 implementation plan

Findings from desk research (Microsoft Open Specifications, SQL Server docs, third-party protocol
implementations), code tracing against commit `d7cc7cc`, and a live Phase 0 capture against a
dockerised SQL Server 2025 CU11 instance (`17.0.5065.9`) using Microsoft ODBC Driver 18.7 and
`sqlcmd -N s`. Items marked ⚠️ were third-party-sourced before the capture; the Phase 0 results
below now supersede them.

Companion document: [SQL Server / TDS version support](sql-server-version-support.md), which covers the
version behaviour of the proxy as it exists today.

## Verdict

* **SQL Server 2025 in its default configuration: expected to work unchanged.** TDS 7.4 was not revised
  for 2025, so the proxy's 7.4 clamp and its semantic level comparisons remain correct.
* **TDS 8.0 ("strict encryption"): implemented on both legs.** A TLS ClientHello as the first byte
  now selects a TLS-first handshake with ALPN `tds/8.0`, PRELOGIN and LOGIN7 are read from inside that
  TLS session, and the strict LOGIN7 keeps its 7.4 layout when re-serialized. A listener can also reach
  a server that enforces strict encryption with `serverEncryption="strict"`, validating the server
  certificate against the platform trust store.
* **Classic TLS to the server (`serverEncryption="mandatory"`) is implemented too**, using the
  TDS 7.x tunnelled handshake in the opposite direction. It was initially adapter-tested only because
  the first live strict instance rejected a plaintext PRELOGIN; the Testcontainers suites now exercise
  it end to end with Microsoft.Data.SqlClient, ODBC Driver 18.7 and a server configured with
  `Force Encryption = Yes`.
* Strict is opt-in on the server today (`Force Strict Encryption` defaults to off), but SQL Server 2025
  widened TDS 8.0 support across the in-box toolchain, so the direction of travel is clear.

## Implementation status

Progress is tracked in [project-docs/done/tds8-implementation.md](../project-docs/done/tds8-implementation.md).

- [x] Phase 0 — verify the wire facts against a live strict instance (dockerised SQL Server 2025
      CU11, `network.forcestrict=1`, ODBC Driver 18.7 `sqlcmd -N s`; see [Phase 0 results](#phase-0-results-live-sql-server-2025))
- [x] Phase 1 — separate transport from protocol (client leg)
- [x] Phase 2 — accept strict clients (client leg)
- [x] Phase 3 — talk strict to the server (server leg)
- [x] Phase 4 — normalize TDS version handling
- [x] Phase 5 — config, integration tests, live smoke test, docs.
  - [x] Testcontainers SQL Server 2025 integration suite (strict/strict, strict/plaintext and 7.x
        mandatory/mandatory through a real listener).
  - [x] `requireClientTds8` listener setting (rejects 7.x clients and strict clients without ALPN).
  - [x] Fake strict client/server integration tests and a `TDSConnection`-level suite that needs no
        SQL Server or Docker.
  - [x] TDS 7.x regression pass against a Testcontainers SQL Server 2022 instance.
  - [x] ODBC Driver 18.7 tunnelled-handshake tests (the container's `sqlcmd`) against both SQL Server
        2022 and 2025.
  - [x] ODBC Driver 18.7 strict-mode logins (`sqlcmd -N s`) through strict and plaintext server legs on
        SQL Server 2025, with certificate validation against the proxy's generated certificate.
  - [x] `serverEncryption="mandatory"` against a Testcontainers SQL Server 2022 instance with
        `Force Encryption = Yes`, plus the rejection path when the server leg is `optional`.
  - [x] Performance benchmark of the two-TLS-leg hot paths (`src/TDSProxyBenchmarks`, results in
        [project-docs/benchmarks/tds8-tls-2026-12-08.md](../project-docs/benchmarks/tds8-tls-2026-12-08.md));
        `serverEncryption="optional"` remains the default.
  - [x] Concurrent-client scalability benchmark (`--concurrency 1,2,4,8`, results in
        [project-docs/benchmarks/tds8-scalability-2026-12-08.md](../project-docs/benchmarks/tds8-scalability-2026-12-08.md)):
        about 4.1x at eight OLTP clients, within 6% across TLS modes; bulk throughput is capped by the
        2-vCPU SQL Server container.

## Findings

### TDS 7.4 is unchanged in 2025

[MS-TDS Appendix A: Product Behavior](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/135d0ebe-5c4c-4a94-99bf-1811eccb9f4a)
lists SQL Server 2025 in scope and states its highest supported TDS version is **8.0** — the level
introduced with SQL Server 2022. There is no TDS 7.5. In the TDS 7.x flow, 2025 clients and servers
exchange the same `0x04000074` / `0x74000004` pair as 2012–2022.

[TDS versions by product](https://www.freetds.org/userguide/ChoosingTdsProtocol.html) and
[tedious](https://github.com/tediousjs/tedious) agree: TDS 7.4 covers SQL Server 2012–2025, TDS 8.0
covers 2022–2025.

### TDS 8.0 moves TLS in front of everything

Per [TDS 8.0](https://learn.microsoft.com/en-us/sql/relational-databases/security/networking/tds-8?view=sql-server-ver17):

| | TDS 7.x | TDS 8.0 (strict) |
| --- | --- | --- |
| First bytes on the socket | `0x12` — PRELOGIN, cleartext | `0x16` — TLS ClientHello |
| TLS | negotiated via pre-login, handshake records tunnelled inside TDS packets | completes **before** any TDS message |
| PRELOGIN | cleartext | inside TLS, after the handshake |
| `ENCRYPTION` option | negotiated | **ignored** in practice: ODBC 18.7 sends `NotSupported` (0x02), SQL Server 2025 answers `0x02`, and the client rejects `0x04` |
| ALPN | none | `tds/8.0` (`74 64 73 2f 38 2e 30`) |
| Data phase | may be cleartext | always encrypted |
| `LOGINACK` version | `0x74000004` | `74 00 00 04` on the wire (big-endian DWORD), decoded as `0x74000004` (7.4 level) |

The server discriminates on the first byte — MS-TDS §3.3.5.1
([Initial State](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/8bfcbcd2-1baf-4792-8fff-86a63a9e90fa))
says the first packet "SHOULD be a PRELOGIN packet … or a TLS ClientHello", identified by `0x12` vs
`0x16`. ALPN `tds/8.0` is registered in
([MS-TDS Standards Assignments](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/9d8480d7-7c33-4592-a66f-48d8bf927662)).

### Why the proxy fails on a strict connection — exact path

`TDSConnection.ProcessConnection` (`TDSConnection.cs:429`, first read at `:433`) opens with
`ReadPreLoginFromClient()` (`:559`), which calls `TDSPacket.ReadAsync(_outsideStream)`. That treats byte
0 as a TDS message type
and bytes 2–3 as a big-endian packet length. A TLS record header is `16 03 01 <len_hi> <len_lo>`, so the
proxy computes a bogus length of `0x0100 + len_hi`, reads that many bytes, and then fails at
`TDSMessage.FromPackets` because `(TDSMessageType)0x16` is not a registered message type.

The failure is caught by the `TDSInvalidPacketException` handler and logged at **`Debug`** as
`Client <ep> sent invalid TDS data` with the message `Unrecognized TDS message type 0x16`. The client
sees a closed socket. That exact log line is the diagnostic signature for "someone turned on strict".

### A second, quieter bug: a strict LOGIN7 could be re-serialized as TDS 7.0

Some TDS 8.0 implementations put `0x08000000` in the LOGIN7 `TDSVersion` field ⚠️ (third-party
[TDS 8.0 test proxy](https://gitcode.com/ZhaoJun-zfh/sqlserver-driver/blob/main/env/sqlserver_tds8_proxy.py)).
The Phase 0 capture shows that Microsoft ODBC Driver 18.7 actually sends `0x74000004`, so that
particular client would not hit the raw comparison. A client that does send `0x08000000` would: the
proxy reads it back as `0x08000000`, which is **less** than `0x72000000`, so:

* `TDSLogin7Message.InterpretPayload` (`TDSLogin7Message.cs:727-729`) takes `is72OrLater = false` and
  `hasExtension = false` — the change-password fields and the entire `FeatureExt` block are skipped.
* `ProcessAndForwardLogin7` then re-generates the payload (`TDSLogin7Message.cs:520`) as a **7.0-shaped**
  message: no `FeatureExt`, so session recovery, UTF-8, column encryption and any 2025 feature
  negotiation would be silently dropped, and the fixed part would be 4 bytes shorter than the client's
  view of it.

So even if the handshake were fixed in isolation, the login would be degraded rather than passed
through. Version handling has to be normalized, not just tolerated. The Phase 0 tamper scenario
(`LOGIN7 TDSVersion` rewritten from `0x74000004` to `0x08000000`) confirms that SQL Server 2025
accepts `0x08000000` and still answers with `0x74000004` in `LOGINACK`.

### What is already fine

| 2025 change | Status |
| --- | --- |
| Version stamp `17.0.<build>.<sub>` (e.g. `17.0.1000.7`) | ✅ `ReadBigEndianUInt32` gives `0x110003E8`, which is `>= 0x0B000000`, so `SendLogin7DeniedResponse` already presumes TDS 7.4 |
| New pre-login options | ✅ None added; unknown option tokens are logged and skipped (`TDSPreLoginMessage.cs:539`) |
| New `FeatureExt` ids | ✅ Parsed as `{ byte id, raw bytes }` and re-serialized verbatim, so unknown ids round-trip to the server intact |
| `vector` / `json` types (`COLMETADATA` type tokens `0xF4`/`0xF5`) ⚠️ | ✅ They only appear in result sets, which the proxy forwards opaquely — it never parses `ColMetaData`/`Row`. Requires a TDS 7.4+ client with a 2025-aware driver, unaffected by the proxy |
| `LOGINACK` / `FEATUREEXTACK` structure | ✅ Unchanged ([MS-TDS §2.2.7.14](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-TDS/490e563d-cc6e-4c86-bb95-ef0186b98032)); the six-token whitelist still covers a normal login response |
| TLS 1.3 (new in 2025) | ✅ A benefit: the proxy terminates TLS itself on .NET 10, which does TLS 1.3, and speaks plaintext to the server. The "TDS 7.x cannot do TLS 1.3" limitation applies to the leg the proxy removes |

### How likely is strict to be turned on

`Force Strict Encryption` is an opt-in per-instance flag: default **No / 0** on Windows and
`network.forcestrict = 0` on
[Linux](https://learn.microsoft.com/en-us/sql/linux/configure/mssql-conf?view=sql-server-linux-ver17).
[Connect with strict encryption](https://learn.microsoft.com/en-us/sql/relational-databases/security/networking/connect-with-strict-encryption?view=sql-server-ver17)
spells out the decision tree: `strict` only when Force Strict is on, `mandatory` when only Force
Encryption is on, otherwise `optional`/TDS 7.x. An independent test on build `17.0.5015.4` observed
`force_strict = 0` ([SQL Server Science](https://www.sqlserverscience.com/security/unencrypted-connections/)).

But SQL Server 2025 substantially *widens* TDS 8.0 support — to `sqlcmd`, `bcp`, SQL Server Agent,
Database Mail, linked servers, replication, log shipping, Always On and PolyBase, with several flagged
as breaking changes. Two ways this reaches the proxy before anyone flips the server switch:

1. An application or tool upgrades to a driver defaulting to `Encrypt=strict`.
2. A security review turns on Force Strict Encryption because the toolchain now supports it.

### Adjacent client-side gotchas (not protocol issues)

* **TLS floor.** Modern .NET's `SslStream` defaults to TLS 1.2+, so a pre-2017 driver stuck on
  TLS 1.0/1.1 now fails its handshake with the proxy where it previously succeeded.
* **Encryption defaults.** ODBC Driver 18 / OLE DB 19 / Microsoft.Data.SqlClient 4+ default
  `Encrypt=true` with certificate validation, and `sqlcmd`'s `-N` now defaults to mandatory. Because the
  proxy presents its own certificate, clients must trust it. In strict mode `TrustServerCertificate` is
  *ignored*, so the proxy's certificate must be valid and hostname-matching — see the risks section. The
  integration suite exercises exactly that: the generated proxy certificate carries SANs for the names
  the tests use and is added to the SQL Server container's OpenSSL bundle before `sqlcmd -N s` runs.

## Implementation plan for TDS 8.0

High level, phased. The single most important structural insight: **the two legs of the proxy are
independent**, and each can be upgraded to TDS 8.0 separately.

```
                 client leg                          server leg
  today:  client ──TDS7.x(cleartext prelogin)──▶ proxy ──TDS7.x plaintext──▶ SQL Server
  phase 2: client ──TDS8.0(TLS first)─────────▶ proxy ──TDS7.x plaintext──▶ SQL Server
  phase 3: client ──TDS8.0 or TDS7.x──────────▶ proxy ──TDS8.0(TLS first)─▶ SQL Server
```

Phase 2 alone makes the proxy usable by strict clients (the common case, since the *client* is usually
the thing that changed). Phase 3 is only required when the *server* enforces strict.

### Phase 0 results (live SQL Server 2025)

Run on 2026-12-08 against SQL Server 2025 CU11 (`17.0.5065.9`,
`mcr.microsoft.com/mssql/server:2025-CU11-ubuntu-24.04`, `network.forcestrict=1`). The client was
Microsoft ODBC Driver 18.7's `sqlcmd -N s`; TLS was terminated by a throwaway Python proxy so PRELOGIN
and LOGIN7 could be read in the clear. Nine scenarios covered the direct connection, the full proxy,
ALPN variations and field tampering.

| Question | Observed |
| --- | --- |
| First byte / ALPN | `0x16`; ClientHello offers exactly `tds/8.0`; server selects `tds/8.0`; TLS 1.3 with `TLS_AES_256_GCM_SHA384` |
| Client PRELOGIN `ENCRYPTION` | `0x02` (`NotSupported`), not `0x04`; VERSION `12 07 00 01 00 00` (ODBC 18.7) |
| Server PRELOGIN `ENCRYPTION` | `0x02`; VERSION `11 00 13 C9 00 00` (17.0.5065) |
| Client LOGIN7 `TDSVersion` | `0x74000004`, not `0x08000000`; length field `373`; packet size `4096` |
| Server `LOGINACK` `TDSVersion` | bytes `74 00 00 04` on the wire = big-endian `0x74000004` |
| ALPN echo required? | No. A client-facing handshake with no ALPN selected still completed login |
| ALPN required on the server leg? | No. Connecting to SQL Server without offering ALPN still completed login; a wrong ALPN (`http/1.1`) failed the handshake |
| Tampered client PRELOGIN `ENCRYPTION` | `0x00` and `0x04` both still allowed login; the strict client ignores the value |
| Tampered server PRELOGIN `ENCRYPTION=0x04` | client failed with `Encryption not supported on SQL Server` |
| Tampered client LOGIN7 `0x08000000` | SQL Server accepted it and `LOGINACK` still reported `0x74000004` |

Conclusions for the implementation:

* The strict client sends `NotSupported` (0x02), not a new "strict" value. The proxy must answer `0x02`
  as well: answering `0x04` makes ODBC 18.7 fail even though encryption is already implicit.
* ALPN `tds/8.0` is offered and selected, but neither ALPN echo nor ALPN on the server leg is required
  for the login to succeed. Advertising it remains useful, but a null selection must not be fatal.
* `0x08000000` is a valid LOGIN7 version that SQL Server 2025 accepts and normalises to 7.4 in
  `LOGINACK`. The semantic-level mapping remains necessary for clients that send it.
* `LOGINACK.TDSVersion` is a big-endian DWORD. The proxy's token parser had read and written it as
  little-endian, and its `Length` also undercounted UTF-16 program names by a factor of two; both are
  fixed and covered by a captured-fixture test.

Reproduction artefacts (probe script, captures and summary) are under `scratch/tds8-probe/` and are not
committed. The committed regression fixtures are the hex payloads in `TDSPreLoginMessageTests` and
`TDSLoginAckTokenTests`.

### Phase 1 — Separate transport from protocol (refactor, no behaviour change)

Make the handshake a *mode* rather than a hard-coded sequence. Today the TLS stack is built eagerly in
the `TDSConnection` constructor (`TDSConnection.cs:357-363`): the adapter and `_outsideSSL` always exist,
and `_insideStream` is always a plain `NetworkStream`.

* Introduce a small transport abstraction: each leg has a `Stream` plus a "graceful close" operation.
  `ForwardOutsideToInside` / `ForwardInsideToOutside` already parameterise the client leg as
  `(Stream)_outsideStream` vs `_outsideSSL` (`TDSConnection.cs:970`, `:1042`); extend the same treatment
  to the server leg.
* Move `TdsSslHandshakeAdapter` + `SslStream` construction out of the constructor and into the TDS 7.x
  handshake step, so the strict path can build `new SslStream(_outsideStream)` directly.
* Add a 1-byte replay wrapper (a `PrefixStream`) so the discriminator byte can be read once and handed to
  whichever handshake runs. Use `SocketFlags.Peek` on `_outsideClient.Client` if a non-consuming peek is
  preferred.
* Extend `StateEnum` (`TDSConnection.cs:55`) so the strict path can enter `SslHandshake` before
  `PreLogin`. The `TdsSslHandshakeAdapter` already branches on `_state == SslHandshake`, so keep the
  TDS 7.x states intact.
* Add a graceful-close step per transport. **This is a real bug-in-waiting:** the forwarding loops end
  with `_insideClient.Client.Shutdown(SocketShutdown.Send)` / `_outsideClient.Client.Shutdown(...)`
  (`TDSConnection.cs:1027-1028`, `:1115`), which bypasses any `SslStream` layered on top and would
  truncate the TLS stream. In strict mode the server leg is TLS, so it needs `SslStream.ShutdownAsync()`
  / dispose before the socket shutdown, exactly as `_outsideSSL.Close()` is relied on today.

Ship this phase on its own — it must be a pure refactor with the existing test suite and a live 7.x
connection unchanged.

### Phase 2 — Accept strict clients (client leg)

* In `ReadPreLoginFromClient` (or just before it), read one byte and branch:
  `0x12` → existing TDS 7.x path; `0x16` → strict path; anything else → current behaviour.
* Strict path: `AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert,
  ApplicationProtocols = [new SslApplicationProtocol("tds/8.0")] }, ct)`, then verify
  `SelectedApplicationProtocol`, then read PRELOGIN **from inside the TLS stream**, then LOGIN7 from the
  same stream. No `TdsSslHandshakeAdapter` is involved.
* Decide ALPN strictness deliberately: requiring ALPN is spec-correct but risks interop if a client omits
  it; accepting a null `SelectedApplicationProtocol` is more forgiving. Recommend: advertise `tds/8.0`,
  log the negotiated value, do not hard-fail on null.
* Keep the existing 10-second budget on the first read (`ReadPreLoginFromClient` uses
  `CancellationTokenSource(10_000)`), and make sure the timeout closes the TLS stream, not just the socket.
* Pre-login handling changes in strict mode:
  * Do **not** rewrite `Encryption = NotSupported` for the server leg (`TDSConnection.cs:656`) — that
    rewriting only makes sense for the 7.x flow.
    * _(Deferred to Phase 3 in the implementation: while the server leg is still plaintext 7.x, the
      value is still forced, otherwise a 7.x server could try to negotiate encryption on a leg that
      cannot do it. The rewrite disappears when the server leg gains its own transport mode.)_

    _Resolved in Phase 3: the forced value is now mode-aware — `NotSupported` for `optional` and
    `strict`, `On` for `mandatory`._
  * Relax the "client must send the ENCRYPTION option" check (`TDSConnection.cs:586`) if Phase 0 shows
    strict clients omit it.
  * The `NotSupported → Required` retort (`TDSConnection.cs:593-598`) is meaningless in strict mode;
    skip it.
  * `Strict = 0x04` was added to `EncryptionEnum` (`TDSPreLoginMessage.cs:78`) for diagnostics only.
    Phase 0 showed ODBC 18.7 rejects `0x04` in a server response, so the proxy answers `NotSupported`
    (0x02), matching what SQL Server 2025 itself sends.

At the end of Phase 2 a strict client can authenticate through the proxy while the server leg stays
plaintext TDS 7.x — sufficient for a client-side rollout.

### Phase 3 — Talk strict to the server (server leg)

* New listener setting describing the server leg, mirroring the connection-string vocabulary users
  already know: `serverEncryption = optional | mandatory | strict` (default `optional` = today's
  plaintext behaviour).
* In `strict`, connect with `SslStream` as a **client**: ALPN `tds/8.0`, `TargetHost` from
  `forwardToHost`, then PRELOGIN/LOGIN7 inside TLS.
* Certificate validation for the server leg, which today (`TDSConnection.cs:361-363`) does not exist at
  all because the leg is plaintext: `serverTrustCertificate` (an explicit opt-out for self-signed
  servers) and `serverHostNameInCertificate`.
* In `mandatory`, use classic TLS-after-PRELOGIN on the server leg (TDS 7.x with encryption) —
  worth supporting simply because it is nearly free once the leg is a `Stream`.
* `ReadPreLoginResponseFromServer` (`TDSConnection.cs:661`) currently rejects a server that answers
  `Encryption = Required` (`:690`). That check has to become mode-aware: in `strict`/`mandatory` it is
  expected, not an error.

Implemented on 2026-12-08; the details and live evidence are in
[project-docs/done/tds8-implementation.md](../project-docs/done/tds8-implementation.md):

* `ListenerElement` / `Configuration.xsd`: `serverEncryption` (default `optional`), `serverTrustCertificate`
  and `serverHostNameInCertificate`. The raw setting is stored as a string because
  `System.Configuration` matches enum names case-sensitively while the documented spelling is lower case.
* `strict` wraps the server-leg `NetworkStream` in an `SslStream` **before** PRELOGIN, offering ALPN
  `tds/8.0` and validating the certificate against `serverHostNameInCertificate` (or `forwardToHost`).
  A dockerised SQL Server 2025 CU11 instance with `network.forcestrict=1` negotiated TLS 1.3 with ALPN
  `tds/8.0` and served logins through the proxy for all three client encryption modes (`sqlcmd -N s`,
  `-N m` and `-N o`).
* `mandatory` upgrades with the classic tunnelled handshake after the server's PRELOGIN response, reusing
  the packet adapter in the opposite direction. The first strict-only test instance closed a plaintext
  PRELOGIN, so the mode was initially covered by adapter and TLS round-trip tests only; the
  Testcontainers suite now exercises it end to end against a SQL Server 2025 instance that accepts
  plaintext PRELOGIN and honours a client's request for TLS.
* PRELOGIN is mode-aware: `strict` ignores the server's `ENCRYPTION` answer, `mandatory` requires
  `On`/`Required`, and `optional` keeps the old "server requires encryption" rejection. A strict server
  leg is told `NotSupported` (what SQL Server 2025 answers itself), a mandatory one `On`.
* The LOGIN7 clamp is skipped for a strict server leg, so the client's version reaches a strict server
  untouched; both modes keep the 7.4 token layouts.
* Everything after LOGIN7 goes through `InsideTdsStream`, so batches, RPCs, MARS and the server-leg TLS
  `close_notify` all travel inside the `SslStream`.

### Phase 4 — Normalize TDS version handling

This is required for Phase 2 to be correct, because of the re-serialization bug above.

* Introduce a version-level helper, e.g. `TdsVersionLevel.FromDword(uint)` returning a semantic level
  (`Tds70` … `Tds74`, `Tds80`), mapping **both** encodings to the right structural behaviour:
  `0x08000000` must count as *at least* 7.4 for the purpose of the LOGIN7 layout (`FeatureExt`,
  change-password fields) and the `Done`/`Message` token layouts.
* Replace the raw `>= 0x72000000` / `>= 0x74000000` comparisons with level comparisons in
  `TDSLogin7Message` (`:534`, `:727`, `:729`), `TDSDoneToken` (`:18`, `:88`, `:104`) and
  `TDSMessageToken` (`:144`, `:153`, `:169`, `:192`). Note `TDSMessageToken` is internally inconsistent
  today: two of those comparisons use `0x7200000` (one hex digit short) while the other two use
  `0x72000000`, so for a TDS 7.1 session the token-length calculation and the `LineNumber` width disagree
  and the stream mis-aligns. Fix that while normalizing.
* Replace the raw `MaxTdsVersion` clamp with a semantic one, `TdsVersions.ClampTo74` (called from
  `ProcessAndForwardLogin7`): rewrite every 7.4-or-later version — including `0x08000000` — to
  `0x74000004` while the server leg is 7.x.
  * _(Deferred to Phase 3 in the implementation: choosing whether to clamp at all has to depend on the
    **server leg**'s mode, because the client leg can be strict while the server leg is 7.x. Until the
    server leg exists, all sessions are clamped to 7.4 and a strict client's `0x08000000` is rewritten —
    which is what a 7.x server needs.)_

  _Resolved in Phase 3: `ProcessAndForwardLogin7` skips the clamp when the server leg is `strict`, so a
  strict server sees the client's announced version unchanged._
* Keep `TDSToken.TdsVersion` at the **7.4 level** even for strict sessions, because the token layouts are
  unchanged. This already falls out of the pre-login-derived table in `SendLogin7DeniedResponse`
  (`TDSConnection.cs:822-835`), which needs no new branch for 2025.

### Phase 5 — Config, tests, docs

* `ListenerElement` + `Configuration.xsd`: the server-leg settings above, plus an optional
  `requireClientTds8` to make strict mandatory for clients (the analogue of Force Strict Encryption).
* Unit tests in `TDSProtocolTests`: strict PRELOGIN fixture, strict LOGIN7 fixture with
  `TdsVersion = 0x08000000` asserting `FeatureExt` round-trips, `TdsVersionLevel` table-driven tests, and
  the `TDSMessageToken` 7.2 off-by-a-hex-digit fix.
* Integration tests: a fake strict server (TLS-first listener) and a fake strict client, verifying
  detection on `0x16`, ALPN negotiation, and that the 7.x path is untouched.
* Containerised integration tests: `src/TDSProxyTests/SqlServer2025IntegrationTests.cs` uses
  `Testcontainers.MsSql` to start SQL Server 2025 CU11 on the host Docker daemon, bakes a generated
  certificate and an `mssql.conf` into `/var/opt/mssql`, creates a non-`sa` SQL login, and drives a real
  `TDSListener` with `Microsoft.Data.SqlClient`. It covers strict client + strict server leg (including
  MARS), strict client + plaintext server leg, and TDS 7.x `Encrypt=Mandatory` client +
  `serverEncryption=mandatory`, the last both with Microsoft.Data.SqlClient and with the container's
  `sqlcmd` (ODBC Driver 18.7). ODBC 18.7 also runs `-N s` against both server-leg modes; because strict
  ignores `-C`, the harness installs the proxy's generated certificate into the container's OpenSSL
  bundle so the driver can validate it.
  The container and certificate are disposed by MSTest `ClassCleanup`; Testcontainers also registers a
  resource reaper for abandoned containers. Docker is therefore a prerequisite for `dotnet test`.
* The TDS 7.x regression pass uses the same harness: `SqlServer2022RegressionTests` starts
  `mcr.microsoft.com/mssql/server:2022-latest` and covers `Encrypt=Optional` and `Encrypt=Mandatory`
  clients against a plaintext server leg, `Encrypt=Mandatory` against `serverEncryption=mandatory`
  (with Microsoft.Data.SqlClient and with `sqlcmd -N m`), `Encrypt=Strict` against a plaintext server
  leg, and MARS through the mandatory leg. `SqlServer2022ForceEncryptionTests` starts a third container
  with `Force Encryption = Yes` and verifies the mandatory server leg against a server that refuses
  plaintext, plus the `optional`-leg rejection. `sqlcmd` runs inside the container and reaches the
  proxy on the test host through `host.docker.internal`.
* `TDSConnectionIntegrationTests` is the Docker-free complement: a hand-written TDS 7.x client and a
  hand-written strict client drive a real `TDSListener`, and fake servers cover a strict TLS-first
  server and a 7.x server that upgrades to tunnelled TLS.
* Live smoke test through the actual proxy against SQL Server 2025 with `Force Strict Encryption = Yes`
  using `sqlcmd -N s`, plus a regression pass against a 7.x instance (`-N o`). Phase 0 already completed
  the strict login against SQL Server 2025, both directly and through a throwaway TLS-terminating proxy,
  so what remains is exercising `TDSConnection` end to end.
  * _(Done for the strict server leg on 2026-12-08: `sqlcmd -N s`, `-N m` and `-N o` all logged in
    through the proxy.)_
  * _(Done on 2026-12-08: `SqlServer2022RegressionTests` runs the TDS 7.x regression pass against a
    Testcontainers SQL Server 2022 instance on every `dotnet test`, covering plaintext, mandatory and
    MARS connections through the proxy.)_
* Update [sql-server-version-support.md](sql-server-version-support.md) to move 2025 from "expected" to
  "supported" and document the new settings.

Progress (2026-12-08): Phase 5 is complete. `requireClientTds8` rejects 7.x clients and strict clients
that do not negotiate ALPN; `TDSConnectionIntegrationTests` drives a real listener with hand-written
strict and 7.x clients and fake strict/mandatory servers, including a fake server that answers
`Required`; `SqlServer2022RegressionTests` adds the TDS 7.x regression pass with Microsoft.Data.SqlClient
and `sqlcmd -N m` (ODBC Driver 18.7); `SqlServer2025IntegrationTests` covers MARS over the strict server
leg with a strict client, ODBC 18.7 over the mandatory leg, and ODBC 18.7 strict mode (`sqlcmd -N s`)
through both the strict and plaintext server legs; `SqlServer2022ForceEncryptionTests` runs
`serverEncryption="mandatory"` against a server with `Force Encryption = Yes`. `dotnet test
src/TDSProxy.sln` now runs 74 tests: 41 protocol tests, 33 proxy/integration tests and three
Testcontainers SQL Server instances (two 2022, one 2025). No known coverage gaps remain for the scenarios
listed in this document.

### Risks and open questions

* **Strict encryption exists to stop exactly this kind of proxy.** It is mandatory encryption *plus*
  certificate validation with no `TrustServerCertificate` escape. A proxy that terminates TLS must
  present a certificate that every client trusts and that matches the hostname clients use; if clients
  also pin certificates, the proxy is out of the picture by design. Supporting TDS 8.0 is therefore as
  much a certificate-distribution decision as an engineering one, and it should be surfaced to whoever
  owns the deployment before strict mode is turned on.
* **Two TLS sessions per connection.** The 2026-12-08 benchmark quantifies this: two TLS legs cost
  about 40% of download throughput, 31% of upload throughput, 11% of `SELECT 1` latency and 5% of
  connection setup, while proxy CPU per MiB downloaded rises by 53%. The server leg is the expensive
  half. Strict is within 3.2% of 7.x TLS on both legs on every workload and within 0.1% on download
  CPU, so the number of TLS sessions matters more than the TDS version; `optional` stays the default
  and `strict` is recommended only when both legs must be encrypted. See
  [the benchmark](../project-docs/benchmarks/tds8-tls-2026-12-08.md).
* **Phase 0 resolved the wire details for ODBC Driver 18.7 and SQL Server 2025 CU11.** The
  Testcontainers suite now adds Microsoft.Data.SqlClient in strict mode on the same server and ODBC 18.7
  `-N s` against both server-leg modes, which widens the evidence. Other drivers and builds may still
  differ: the `0x08000000` LOGIN7 variant stays supported defensively, and ALPN echo is deliberately not
  required.
* **TDS 7.x clients tunnel only the handshake, and only the client's first record.** Live testing
  showed ODBC Driver 18.7 sending the ClientHello in PRELOGIN packets but its Finished and every later
  record as raw TLS. The packet adapter therefore switches to raw records as soon as the peer sends
  one, and the client-leg server disables TLS resumption so it emits no post-handshake session ticket
  while still wrapping. Without that, a ticket wrapped in a TDS packet reaches the client's TLS engine
  and it aborts with `wrong version number`.
* **`Force Encryption = Yes` answers `Required` only to clients that did not ask for encryption.** The
  proxy's mandatory server leg sends `ENCRYPTION=On`, so the test server answers `On` and the login
  proceeds; the `Required` acceptance path is covered by a fake server, and the real forced server
  proves the leg refuses plaintext by rejecting an `optional` server leg. A client that connects to the
  proxy in clear and expects the proxy to upgrade on its behalf must therefore configure
  `serverEncryption="mandatory"`; the proxy never silently relies on the server to force TLS.
* **MARS inside strict** is unaffected (SMP framing is orthogonal to TLS), and is covered by
  `SqlServer2022RegressionTests.TestMarsThroughMandatoryServerLeg` and
  `SqlServer2025IntegrationTests.TestMarsThroughStrictServerLeg`, the latter using a strict client and a
  strict server leg.

### Non-goals

* Pre-TDS-7 clients (SQL Server 6.5 and earlier) — out of scope, unchanged.
* Transparent (non-terminating) TLS passthrough — incompatible with the proxy's authentication and
  LOGIN7 rewriting, which is its entire purpose.
* `vector` / `json` parsing — they need no special handling because result sets are forwarded opaquely.

## Sources

* [MS-TDS Appendix A: Product Behavior](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/135d0ebe-5c4c-4a94-99bf-1811eccb9f4a) — SQL Server 2025 scope, TDS 8.0 ceiling, `0x04000074`/`0x74000004`
* [MS-TDS §3.3.5.1 Initial State](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/8bfcbcd2-1baf-4792-8fff-86a63a9e90fa) — `0x12` vs `0x16` discriminator
* [MS-TDS Standards Assignments](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/9d8480d7-7c33-4592-a66f-48d8bf927662) — ALPN `tds/8.0`
* [MS-TDS §2.2.6.5 PRELOGIN](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/60f56408-0188-4cd5-8b90-25c6f2423868) — VERSION option layout, encryption value ignored in 8.0
* [MS-TDS §2.2.7.14 LOGINACK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-TDS/490e563d-cc6e-4c86-bb95-ef0186b98032)
* [TDS 8.0](https://learn.microsoft.com/en-us/sql/relational-databases/security/networking/tds-8?view=sql-server-ver17) — flows, driver minimums, SQL Server 2025 feature coverage
* [Connect with strict encryption](https://learn.microsoft.com/en-us/sql/relational-databases/security/networking/connect-with-strict-encryption?view=sql-server-ver17) — opt-in enforcement, encryption decision tree
* [Configure SQL Server settings on Linux](https://learn.microsoft.com/en-us/sql/linux/configure/mssql-conf?view=sql-server-linux-ver17) — `network.forcestrict` default
* [SQL Server 2025 builds](https://learn.microsoft.com/en-us/troubleshoot/sql/releases/download-and-install-latest-updates) — 17.0.x version stamps
* [TLS 1.3 support](https://learn.microsoft.com/en-us/sql/relational-databases/security/networking/tls-1-3?view=sql-server-ver17) — TDS 7.x cannot use TLS 1.3
* [FreeTDS: Choosing a TDS protocol version](https://www.freetds.org/userguide/ChoosingTdsProtocol.html) — version/product matrix
* Third-party (⚠️ used only for items flagged above): [bitsql TDS protocol notes](https://github.com/mirek/bitsql/blob/main/.claude/skills/tds-protocol/state-machines-and-notes.md), [TDS 8.0 test proxy](https://gitcode.com/ZhaoJun-zfh/sqlserver-driver/blob/main/env/sqlserver_tds8_proxy.py), [SQL Server Science](https://www.sqlserverscience.com/security/unencrypted-connections/)
