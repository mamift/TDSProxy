# SQL Server / TDS version support

TDSProxy is a TDS protocol proxy for Microsoft SQL Server. It is **not tied to a specific SQL Server
release**: it speaks TDS 7.x and adapts to whatever the client and server negotiate, with a ceiling of
TDS 7.4. Any SQL Server from 7.0/2000 upward should work in principle; the modern end (2012 and later)
is the well-trodden path — the `MaxTdsVersion` constant and every test fixture are 7.4.

What it *is* coupled to is not the server version but the shape of the **login response**. See
[The login response is the real constraint](#the-login-response-is-the-real-constraint).

Line references below are against commit `d7cc7cc` (`feature/modern-dotnet`).

For SQL Server 2025 specifically — including why TDS 8.0 ("strict encryption") is the one thing this
proxy cannot serve, and what it would take to change that — see
[SQL Server 2025 compatibility and the TDS 8.0 implementation plan](sql-server-2025-tds-8.md).

## Summary

| Connection phase | Version-aware? | Notes |
| --- | --- | --- |
| Pre-login (client → proxy) | No | Whole option table decoded, unknown options logged and skipped |
| Login7 (client → proxy → server) | Mildly | TDS version clamped at 7.4; offset blocks switched on 7.2/7.4 |
| Login response (server → proxy → client) | **Yes, narrowly** | Only 6 token types implemented; anything else ⇒ `Login denied` |
| Post-login forwarding | No | Opaque packet copy; no token interpretation at all |

## Pre-login: version-agnostic

`TDSPreLoginMessage` (`src/TDSProtocol/TDSPreLoginMessage.cs`) decodes the complete option table:

| Token | Id | Purpose |
| --- | --- | --- |
| `Version` | 0x00 | Server version stamp (6 bytes) |
| `Encryption` | 0x01 | `Off` / `On` / `NotSupported` / `Required` |
| `InstOpt` | 0x02 | Instance name (multi-byte, null-terminated) |
| `ThreadId` | 0x03 | Client thread id |
| `Mars` | 0x04 | MARS requested |
| `TraceId` | 0x05 | Connection/activity id (SQL Server 2012+) |
| `FedAuthRequired` | 0x06 | Federated auth flag (SQL Server 2016+ / Azure) |
| `Nonce` | 0x07 | FedAuth nonce |

Unknown option tokens are logged and skipped rather than treated as fatal
(`TDSPreLoginMessage.cs:539`), so new server options do not break the proxy.

The only hard requirement is that the client sends the `ENCRYPTION` option; a pre-login without it is
dropped (`TDSConnection.cs:586`).

The proxy then rewrites the message before forwarding: the client side is always forced to encrypt
(`Encryption = Required` unless `allowunencrypted` was passed on the command line), and the server side
is always told `Encryption = NotSupported` (`TDSConnection.cs`, `ProcessAndForwardPreLogin` /
`ProcessAndForwardPreLoginResponse`). TLS is therefore terminated at the proxy — see
[TLS notes](#tls-notes).

## Login7: mildly version-aware

`TDSLogin7Message` (`src/TDSProtocol/TDSLogin7Message.cs`) is switched on the announced TDS version:

* `>= 0x72000000` (7.2+) — the extra `ibChangePassword`/`cchChangePassword`/`cbSSPILong` fields
  (`TDSLogin7Message.cs:534`, `:729`)
* `>= 0x74000000` (7.4+) **and** `OptionFlags3.Extension` set — the `FeatureExt` block, and
  `ibFeatureExtLong` may only appear in 7.4+ (`TDSLogin7Message.cs:727`)

The proxy **clamps the announced version at 7.4**:

```csharp
if (login7.TdsVersion >= MaxTdsVersion)
    login7.TdsVersion = MaxTdsVersion;          // MaxTdsVersion = 0x74000004
```

(`TDSConnection.cs:28`, `:863`). In practice this is a no-op, because 7.4 clients already announce
`0x74000004`; it exists so that a hypothetical newer client cannot ask the server for a TDS dialect the
proxy does not understand. The upshot is that **SQL Server 2012, 2014, 2016, 2017, 2019, 2022 and Azure
SQL are all indistinguishable to the proxy** — they all present as 7.4.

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

Because the proxy terminates TLS toward the client and speaks plaintext to the server:

* Server-side TLS settings (`Force Encryption`, certificate config, TLS versions) are irrelevant — the
  server never sees an encrypted connection.
* Client-side TLS version and cipher selection come from `SslStream` and the OS TLS stack
  (`TDSConnection.cs:460`), not from the proxy. The proxy does not pin a TLS version.
* `src/TDSProtocol/SSLPacket.cs` contains a record-layer version table that maps up to TLS 1.2
  (`0x0303`); it is unused by the proxy and only relevant to consumers of the library.
* The TDS-wrapped SSL handshake itself (TDS packets with type `PreLogin`/`TabularResult` carrying raw
  SSL records) is handled by `TdsSslHandshakeAdapter` inside `TDSConnection`.

## Practical compatibility

* **Servers**: SQL Server 2000 → 2025, plus Azure SQL, are all expected to work on the wire, as long as
  the server is not configured to require TDS 8.0 / strict encryption — see
  [the 2025 & TDS 8.0 document](sql-server-2025-tds-8.md). There is no live-server compatibility matrix
  in this repository — these conclusions come from the code paths above, and the unit tests only
  exercise message parsing/layout, not a real server.
* **Clients**: anything that speaks pre-login + Login7 and offers the `ENCRYPTION` option — i.e. the
  standard ODBC, OLE DB, SqlClient, JDBC, sqlcmd and go-mssqldb style drivers. Clients using integrated
  security or federated auth are rejected by design.
* **Not supported**: pre-TDS-7 clients (SQL Server 6.5 and earlier, which have no pre-login message), and
  TDS 8.0 "strict encryption" clients (`Encrypt=strict`), which send TLS before pre-login.

## Diagnosing a "Login denied"

Because every failure path collapses into a generic message for the client, look at the proxy log:

* *"Client ... sent a ... message when expecting a Login7 message"* — driver chose a different auth flow.
* *"Server ... sent invalid TDS message within valid TDS packets"* — token-level parse failure; almost
  always a token type in the whitelist above that is not implemented.
* *"SQL Server denied login with the following error messages:"* — the server itself refused; the token
  text is logged.
* *"Unable to resolve forwardToHost=..."* — no login attempt happened at all; DNS/config problem.

## Keeping this document accurate

The claims above are anchored to specific members, which is why most references are by symbol rather
than line number:

* `TDSConnection` — `MaxTdsVersion`, `ReadLogin7FromClient`, `ProcessAndForwardLogin7`,
  `ReadAndProcessLogin7Response`, `SendLogin7DeniedResponse`
* `TDSProtocol` — `TDSPreLoginMessage`, `TDSLogin7Message`, `TDSToken`, `TDSTokenStreamMessage`,
  `TDSPacket`, `SMPPacket`
* The token whitelist is whatever `TDSToken` subclasses exist in `src/TDSProtocol/`; adding a class
  automatically widens it. Re-run the table above if any `TDSTokenType` member gains an implementation.
