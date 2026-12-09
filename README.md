# SQL Server / TDS version support

TDSProxy is a TDS protocol proxy for Microsoft SQL Server. It is **not tied to a specific SQL Server
release**: it speaks TDS 7.x and adapts to whatever the client and server negotiate, with a ceiling of
TDS 7.4 on the server leg. Any SQL Server from 7.0/2000 upward should work in principle; the modern end
(2012 and later) is the well-trodden path — the 7.4 clamp and every test fixture are 7.4.

On the **client leg** the proxy also accepts TDS 8.0 ("strict encryption"), as used by `Encrypt=strict`
clients and enforced by SQL Server 2022/2025 with `Force Strict Encryption = Yes`: a TLS ClientHello as
the first byte selects a TLS-first handshake with ALPN `tds/8.0`. The **server leg** is selected per
listener with `serverEncryption`: `optional` (default, plaintext TDS 7.x), `mandatory` (TDS 7.x with TLS
negotiated through PRELOGIN) or `strict` (TDS 8.0, TLS with ALPN `tds/8.0` before PRELOGIN). Either leg
can be strict independently of the other.

The proxy's own version is stamped once in `Version.props` at the repository root (`0.10.1`) and applied
to every project by `Directory.Build.props`; it describes the build, not the TDS version it speaks.

What it *is* coupled to is not the server version but the shape of the **login response**. See
[The login response is the real constraint](#the-login-response-is-the-real-constraint).

Line references below are against commit `d7cc7cc` (`feature/modern-dotnet`).

For SQL Server 2025 specifically — including TDS 8.0 status and remaining work — see
[SQL Server 2025 compatibility and the TDS 8.0 implementation plan](project-docs/done/sql-server-2025-tds-8.md).

## Summary

| Connection phase | Version-aware? | Notes |
| --- | --- | --- |
| Client TLS setup | **Yes** | TDS 7.x (pre-login first, TLS tunnelled) or TDS 8.0 (TLS first, ALPN `tds/8.0`) |
| Pre-login (client → proxy) | No | Whole option table decoded, unknown options logged and skipped; `Encryption` ignored for strict clients |
| Login7 (client → proxy → server) | Mildly | TDS version clamped at 7.4; offset blocks switched on semantic 7.2/7.4 level |
| Login response (server → proxy → client) | **Yes, narrowly** | Only 6 token types implemented; anything else ⇒ `Login denied` |
| Post-login forwarding | No | Opaque packet copy; no token interpretation at all |

## Pre-login: version-agnostic

`TDSPreLoginMessage` (`src/TDSProtocol/TDSPreLoginMessage.cs`) decodes the complete option table:

| Token | Id | Purpose |
| --- | --- | --- |
| `Version` | 0x00 | Server version stamp (6 bytes) |
| `Encryption` | 0x01 | `Off` / `On` / `NotSupported` / `Required` / `Strict` (0x04, parsed for diagnostics only; Phase 0 saw strict clients send `NotSupported`) |
| `InstOpt` | 0x02 | Instance name (multi-byte, null-terminated) |
| `ThreadId` | 0x03 | Client thread id |
| `Mars` | 0x04 | MARS requested |
| `TraceId` | 0x05 | Connection/activity id (SQL Server 2012+) |
| `FedAuthRequired` | 0x06 | Federated auth flag (SQL Server 2016+ / Azure) |
| `Nonce` | 0x07 | FedAuth nonce |

Unknown option tokens are logged and skipped rather than treated as fatal
(`TDSPreLoginMessage.cs:539`), so new server options do not break the proxy.

For TDS 7.x clients the only hard requirement is that the client sends the `ENCRYPTION` option; a
pre-login without it is dropped. TDS 8.0 strict clients may omit it, because the option is documented
as ignored once TLS is up, so a missing value is only logged for them.

The proxy then rewrites the message before forwarding: a TDS 7.x client side is forced to encrypt
(`Encryption = Required` unless `allowunencrypted` was passed on the command line), while a TDS 8.0
strict client is answered `NotSupported` (0x02) because TLS is already the transport and ODBC Driver
18.7 rejects `0x04`. On the server side the forwarded value follows `serverEncryption`: `NotSupported`
for `optional` (plaintext) and `strict` (what SQL Server 2025 answers itself over strict TLS), `On` for
`mandatory` (`TDSConnection.cs`, `ProcessAndForwardPreLogin` / `ProcessAndForwardPreLoginResponse`).
TLS is therefore terminated at the proxy — see [TLS notes](#tls-notes).

## Login7: mildly version-aware

`TDSLogin7Message` (`src/TDSProtocol/TDSLogin7Message.cs`) is switched on the semantic level of the
announced TDS version (`TdsVersions.LevelOf`, `src/TDSProtocol/TdsVersionLevel.cs`):

* at least 7.2 — the extra `ibChangePassword`/`cchChangePassword`/`cbSSPILong` fields
* at least 7.4 **and** `OptionFlags3.Extension` set — the `FeatureExt` block, and `ibFeatureExtLong` may
  only appear in 7.4+

A raw comparison would be wrong for a strict client that announces `0x08000000` — numerically below
every 7.x value but structurally identical to 7.4. The level mapping treats it as at least 7.4, so that
client's `FeatureExt` block is preserved when the proxy re-serializes the login. The Phase 0 capture
shows Microsoft ODBC Driver 18.7 actually sends `0x74000004`, but SQL Server 2025 accepts `0x08000000`
and normalises it to 7.4 in `LOGINACK`, so the mapping stays as a defensive fallback.

The proxy **clamps the announced version at 7.4**:

```csharp
login7.TdsVersion = TdsVersions.ClampTo74(login7.TdsVersion);
```

(`TDSConnection.cs`). The clamp uses the semantic level, not a raw `>=`, so a strict client's
`0x08000000` is rewritten to `0x74000004` for a non-strict server leg. It is skipped when
`serverEncryption="strict"`, because that server speaks TDS 8.0 itself and should see the client's
announced version. TDS 7.4 is a no-op, and a hypothetical newer client cannot ask a 7.x server for a
dialect the proxy does not understand. The upshot is that **SQL Server 2012, 2014, 2016, 2017, 2019,
2022 and Azure SQL are all indistinguishable to the proxy** — they all present as 7.4.

## The login response is the real constraint

After forwarding `Login7`, the proxy reads the server's response and parses the token stream
(`TDSConnection.cs:888`, `ReadAndProcessLogin7Response`). Only six token types have implementations:

| Token | Id | Class |
| --- | --- | --- |
| `EnvChange` | 0xE3 | `TDSEnvChangeToken` |
| `Error` | 0xAA | `TDSErrorToken` |
| `FeatureExtAck` | 0xAE | `TDSFeatureExtAckToken` |
| `Info` | 0xAB | `TDSInfoToken` |
| `LoginAck` | 0xAD | `TDSLoginAckToken` |
| `Done` | 0xFD | `TDSDoneToken` |

The registry is built by reflecting over every concrete `TDSToken` subclass in `TDSProtocol`
(`TDSToken.cs`, `ConcreteTypeConstructors`), so a token type with no class throws
`KeyNotFoundException` → wrapped as `TDSInvalidMessageException`. That is caught and converted into a
generic `Login denied` response to the client (`TDSConnection.cs:955`).

Consequences:

* **No `DoneProc` (0xFE) / `DoneInProc` (0xFF)**, no `Sspi` (0xED), no `SessionState` (0xE4), no
  `ColMetaData`/`Row`/`NbcRow`. A login response containing any of them is rejected even when the
  credentials were fine — the client just sees "Login denied" and the real reason only appears in the
  proxy's log.
* Parsing **stops at the first `Done` token without the `More` flag**
  (`TDSTokenStreamMessage.cs:129`), so only the first batch of the response is interpreted.
* The only success criterion is *"a `LoginAck` token appeared"*. If it did, the response is forwarded
  to the client byte-for-byte, so anything the proxy did not understand in the tail is still delivered.

`LOGINACK.TDSVersion` is a big-endian DWORD on the wire (`74 00 00 04` in the Phase 0 capture); the
parser previously read and wrote it little-endian and its `Length` undercounted UTF-16 `ProgName` by a
factor of two. Both are fixed and covered by `TDSLoginAckTokenTests`, using bytes captured from SQL
Server 2025.

This is the boundary to watch when wiring up an unfamiliar server or driver: exotic login responses
(Windows/Azure AD authentication, session recovery, some older or heavily-patched builds) fail here, not
on the SQL Server version number.

## Post-login: version-independent

Once the login handshake completes, `ForwardOutsideToInside` / `ForwardInsideToOutside`
(`TDSConnection.cs:966`, `:1038`) do not parse payloads at all — they read a packet header and copy the
bytes to the other side. SQL batches, RPCs, bulk load, attention and transaction manager requests all
pass through untouched, and anything the client and server agree on at the wire level works regardless
of version.

Two header formats are recognised:

* **TDS packets** — 8-byte header (`TDSPacket`, `src/TDSProtocol/TDSPacket.cs`)
* **SMP packets** — 16-byte header, for MARS (`SMPPacket`, `src/TDSProtocol/SMPPacket.cs`)

The one hard gate is the leading packet-type byte: if it is neither a known `TDSMessageType` nor the SMP
type `0x53`, the connection is killed (`TDSConnection.cs:982`, `:1053`; see also
`TDSPacket.IsTDSPacketType`).

## Where a version number *does* matter: the synthesized denial

When the proxy itself denies a login (bad credentials, unsupported auth, `sa` attempt, unparseable
response), it must fabricate a `TabularResult` containing an `Error` token and a `Done` token. The
framing of those tokens depends on the TDS version, so the proxy derives it from the server's pre-login
version stamp (`TDSConnection.cs:819`, `SendLogin7DeniedResponse`):

| Server version stamp | Assumed SQL Server | TDS version used |
| --- | --- | --- |
| `>= 0x0B000000` | 2012 (11.0) or later | 7.4 `0x74000004` |
| `>= 0x0A320000` | 2008 R2 (10.50) | 7.3B `0x730B0003` |
| `>= 0x0A000000` | 2008 (10.x) | 7.3A `0x730A0003` |
| `>= 0x09000000` | 2005 (9.x) | 7.2 `0x72090002` |
| `>= 0x08000180` | 2000 SP1 (8.0.384) | 7.1 `0x71000001` |
| `>= 0x08000000` | 2000 (8.0.yyy) | 7.0 `0x07010000` |
| otherwise | 7.0 | 7.0 `0x07000000` |

This table is the most explicit statement of intended version coverage in the codebase: SQL Server 7.0
through 2012 and later, adaptive rather than fixed.

## Deliberate rejections, independent of version

These are refused regardless of server version (`TDSConnection.cs`, `ReadLogin7FromClient`):

* Username `sa` — short-circuited before authentication
* Integrated security (`OptionFlags2.IntegratedSecurity`)
* SSPI payloads (`Login7.SSPI` non-empty)
* Federated authentication (`FeatureExt` contains `FeatureId.FedAuth`)
* User instances / `AttachDBFile` (`OptionFlags3.UserInstance` or non-empty `AttachDBFile`)

The proxy authenticates users itself and replays the connection as a plain SQL login, so SSPI and
federated auth have no meaning in this design.

## TLS notes

TLS is always terminated at the proxy; each leg has its own shape, selected by `serverEncryption` for the
server leg and by the first byte on the wire for the client leg:

* `optional` (server leg, default): plaintext TDS 7.x. Server-side TLS settings (`Force Encryption`,
  certificate config, TLS versions) are irrelevant — the server never sees an encrypted connection.
* `strict` (server leg): `SslStream` as a client before PRELOGIN, ALPN `tds/8.0`, `TargetHost` from
  `serverHostNameInCertificate` or `forwardToHost`. Certificate validation uses the platform trust store;
  `serverTrustCertificate="true"` turns it off for self-signed servers.
* `mandatory` (server leg): classic tunnelled handshake after the server's PRELOGIN response (TDS 7.x
  encryption), reusing the same packet adapter in the opposite direction. Both `On` and `Required`
  responses are accepted: a server with `Force Encryption = Yes` answers `Required` to a client that
  did not ask for encryption, while the proxy's request of `On` normally gets `On`.
* Client leg, TDS 7.x: the TDS-wrapped SSL handshake (TDS packets with type `PreLogin`/`TabularResult`
  carrying raw SSL records), handled by `TdsTlsPacketStream`. Clients tunnel only the handshake: once the
  peer sends a raw TLS record, the adapter stops wrapping its own writes too.
* Client leg, TDS 8.0 strict: TLS negotiates directly on the socket, before any TDS message, advertising
  ALPN `tds/8.0`; PRELOGIN and LOGIN7 then travel inside the `SslStream`.
* Client-side TLS version and cipher selection come from `SslStream` and the OS TLS stack, not from the
  proxy. The proxy does not pin a TLS version.
* Strict clients do not negotiate `ENCRYPTION`: Phase 0 saw `NotSupported` (0x02) in both directions,
  and ODBC Driver 18.7 rejected a server response of `0x04`. ALPN `tds/8.0` is offered and selected;
  by default a null selection does not stop the login from completing, but the optional
  `requireClientTds8="true"` listener setting rejects a strict client that did not negotiate it (and
  rejects any 7.x client before PRELOGIN).
* `src/TDSProtocol/SSLPacket.cs` contains a record-layer version table that maps up to TLS 1.2
  (`0x0303`); it is unused by the proxy and only relevant to consumers of the library.

### Performance

`serverEncryption` is a performance choice as well as a security one. The 2026-12-08 benchmark
(`src/TDSProxyBenchmarks`, results in
[project-docs/benchmarks/tds8-tls-2026-12-08.md](project-docs/benchmarks/tds8-tls-2026-12-08.md))
measured two TLS legs against a plaintext baseline: about 40% lower download throughput, 31% lower
upload throughput, 11% higher `SELECT 1` latency and 5% higher connection setup, with 53% more proxy
CPU per MiB downloaded. The server leg is the expensive half; client-leg-only TLS costs 6-9% of
download throughput and about 1% of connection setup. Strict and 7.x TLS on both legs are within 3.2%
of each other on every workload and within 0.1% on download CPU, so the number of TLS sessions matters
more than the TDS version. `optional` stays the default; see the benchmark for the full tables and
caveats. A concurrent-client follow-up with the same harness (`--concurrency 1,2,4,8`) found that the
proxy scales 4.04-4.32x at eight OLTP clients, within 6% across all TLS modes, delivering 81-86% of a
direct plaintext connection's query rate (92% of a direct strict connection for `strict-both`). Bulk
download and upload at eight clients are capped by the two-vCPU Docker SQL Server container rather
than by the proxy; see
[project-docs/benchmarks/tds8-scalability-2026-12-08.md](project-docs/benchmarks/tds8-scalability-2026-12-08.md).

## Practical compatibility

* **Servers**: SQL Server 2000 → 2025, plus Azure SQL, work on the wire with the default
  `serverEncryption="optional"`. A server that requires TDS 8.0 / strict encryption needs
  `serverEncryption="strict"` — see
  [the 2025 & TDS 8.0 document](project-docs/done/sql-server-2025-tds-8.md). That combination has
  been exercised end to end: a dockerised SQL Server 2025 CU11 instance with
  `network.forcestrict=1` served logins through the proxy for `sqlcmd -N s`, `-N m` and `-N o`. Every
  `dotnet test` run now starts SQL Server 2025 (`SqlServer2025IntegrationTests`), SQL Server 2022
  (`SqlServer2022RegressionTests`) and a second SQL Server 2022 with `Force Encryption = Yes`
  (`SqlServer2022ForceEncryptionTests`) with Testcontainers, covering `serverEncryption="strict"`,
  `"mandatory"` and `"optional"`, the TDS 7.x plaintext and mandatory paths with Microsoft.Data.SqlClient
  and ODBC Driver 18.7 (`sqlcmd -N m`), ODBC 18.7 strict mode (`sqlcmd -N s`) through both the strict and
  plaintext server legs, MARS through both the 2022 mandatory and 2025 strict server legs, and the
  rejection of an `optional` server leg by a forced server.
* **Clients**: anything that speaks pre-login + Login7 and offers the `ENCRYPTION` option — i.e. the
  standard ODBC, OLE DB, SqlClient, JDBC, sqlcmd and go-mssqldb style drivers — plus TDS 8.0 strict
  clients (`Encrypt=strict`, `sqlcmd -N s`), which send TLS before pre-login. Clients using integrated
  security or federated auth are rejected by design.
* **Not supported**: pre-TDS-7 clients (SQL Server 6.5 and earlier, which have no pre-login message); and
  clients that refuse to trust a TLS-terminating proxy, which strict encryption is specifically designed
  to prevent.

## Diagnosing a "Login denied"

Because every failure path collapses into a generic message for the client, look at the proxy log:

* *"Client ... sent a ... message when expecting a Login7 message"* — driver chose a different auth flow.
* *"Server ... sent invalid TDS message within valid TDS packets"* — token-level parse failure; almost
  always a token type in the whitelist above that is not implemented.
* *"SQL Server denied login with the following error messages:"* — the server itself refused; the token
  text is logged.
* *"Unable to resolve forwardToHost=..."* — no login attempt happened at all; DNS/config problem.
* *"Client ... opened with a TLS ClientHello"* — TDS 8.0 strict detection fired; a failure after this
  line is in the strict TLS handshake, ALPN negotiation or the certificate, not in TDS parsing.
* *"Failed to complete TDS 8.0 strict TLS handshake with server ..."* — server-leg certificate
  validation or ALPN failed; the exception text distinguishes a name mismatch from an untrusted root.
  Check `serverHostNameInCertificate` and the trust store, or set `serverTrustCertificate="true"` for
  a self-signed server.

## Keeping this document accurate

The claims above are anchored to specific members, which is why most references are by symbol rather
than line number:

* `TDSConnection` — `ReadLogin7FromClient`, `ProcessAndForwardLogin7`, `ReadAndProcessLogin7Response`,
  `SendLogin7DeniedResponse`
* `TdsVersions` — `LevelOf`, `IsAtLeast72`, `IsAtLeast74`, `ClampTo74`
* `TdsTlsPacketStream` — packet adapter for the TDS 7.x tunnelled handshake on both legs;
  `ServerEncryptionMode` — `optional`/`mandatory`/`strict` listener setting and
  `ListenerElement.RequireClientTds8` (`Configuration/ListenerElement.cs`)
* `TDSProtocol` — `TDSPreLoginMessage`, `TDSLogin7Message`, `TDSToken`, `TDSTokenStreamMessage`,
  `TDSPacket`, `SMPPacket`
* The token whitelist is whatever `TDSToken` subclasses exist in `src/TDSProtocol/`; adding a class
  automatically widens it. Re-run the table above if any `TDSTokenType` member gains an implementation.

## Running the proxy

`src/TDSProxy.Server` is the default host: it reads its targets and client connection settings from
`appsettings.json` instead of the `tdsProxy` section of an application configuration file, so it can run
outside Windows. Configure the certificate clients are served, the port to listen on, and one entry per
SQL Server under `Proxy:Targets`:

```json
{
  "Proxy": {
    "ClientConnection": {
      "ListenOnPort": 1433,
      "CertificatePath": "/certs/proxy.pfx",
      "CertificatePassword": "",
      "RequireClientTds8": false
    },
    "Targets": [
      {
        "Name": "sql2022",
        "ForwardToHost": "sqlserver",
        "ForwardToPort": 1433,
        "ServerEncryption": "mandatory",
        "ServerTrustCertificate": true
      }
    ]
  }
}
```

Every setting can also come from the environment with a `TDSPROXY_` prefix and a double underscore per
level (`TDSPROXY_Proxy__Targets__0__ForwardToHost=sqlserver`), which is how the compose file overrides the
image defaults. At least one authenticator must be configured under
`Proxy:ClientConnection:Authenticators`; each entry names the assembly and type of an `IAuthenticator`
implementation.

Run it directly with `dotnet run --project src/TDSProxy.Server`, or run the proxy and a SQL Server together
with `docker compose -f docker/docker-compose.yml up`. The compose stack generates a self-signed certificate
into a volume, waits for SQL Server to become healthy, and publishes the proxy on port 11433. The Windows
service in `src/TDSProxy` is unchanged and still reads the `tdsProxy` configuration section.

Client connections are logged with metadata only — remote endpoint, target name, open time, login time,
total lifetime and outcome — and never with credentials:

```
[INF] TDSProxy.TDSConnection - Connection from 172.21.0.2:33335 to sqlserver opened at 2026-12-09T09:53:41.8451778Z and logged in after 32 ms (client TDS 74000004, server leg Mandatory)
[INF] TDSProxy.TDSConnection - Connection from 172.21.0.2:33335 to sqlserver closed after 64 ms (was Connected); it had been forwarding from 172.21.0.2:33335 to 172.21.0.2:1433
```
