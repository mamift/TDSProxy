# About

Track overall project state here: create sub documents for each major phase of work and reference the sub doc from here.

## Current work

- [TDS 8.0 (SQL Server 2022/2025 strict encryption) implementation](tds8-implementation.md) — phased plan from `docs/sql-server-2025-tds-8.md`. Phases 0-4 are complete: the wire facts are verified against dockerised SQL Server 2025 CU11, the client leg accepts strict clients, the server leg speaks `serverEncryption="strict"` (TLS 1.3 with ALPN `tds/8.0`) or `"mandatory"` (7.x tunnelled TLS), and version handling is normalised. `sqlcmd -N s`, `-N m` and `-N o` all log in through the proxy to the strict server. A Testcontainers suite now starts SQL Server 2025 for every `dotnet test` run and covers strict/strict, strict/plaintext and 7.x-mandatory/mandatory combinations. Phase 5 remains: `requireClientTds8`, fake strict client/server integration tests and a non-container `TDSConnection`-level integration suite; a 7.x-server regression pass is also outstanding.