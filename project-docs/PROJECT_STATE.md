# About

Track overall project state here: create sub documents for each major phase of work and reference the sub doc from here.

## Current work

- [TDS 8.0 (SQL Server 2022/2025 strict encryption) implementation](done/tds8-implementation.md) — phased plan from `docs/sql-server-2025-tds-8.md`. Phases 0-5 are complete: the wire facts are verified against dockerised SQL Server 2025 CU11, the client leg accepts strict clients (and can require them with `requireClientTds8`), the server leg speaks `serverEncryption="strict"` (TLS 1.3 with ALPN `tds/8.0`) or `"mandatory"` (7.x tunnelled TLS), and version handling is normalised. `sqlcmd -N s`, `-N m` and `-N o` all log in through the proxy to the strict server. Every `dotnet test` run starts SQL Server 2025 (strict/strict, strict/plaintext, 7.x-mandatory/mandatory) and SQL Server 2022 (7.x plaintext and mandatory legs plus MARS) with Testcontainers. Remaining coverage: MARS over a TDS 8.0 strict leg, and a server with `Force Encryption = Yes`.