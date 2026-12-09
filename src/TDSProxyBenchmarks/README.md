# TDSProxyBenchmarks

Throughput, latency and CPU benchmark for TDSProxy's TLS paths. It answers the question the TDS 8.0
plan left open: what does a second TLS session cost, and should `serverEncryption="strict"` be a
deployment default? It can also sweep the number of concurrent clients, so per-connection cost and
aggregate scalability can be measured in the same run.

The benchmark is a console application, not a test project. It needs Docker because it starts SQL
Server 2025 with `Testcontainers.MsSql`.

## Running

```bash
dotnet run -c Release --project src/TDSProxyBenchmarks -- --output benchmark-results.md
```

Defaults: SQL Server 2025 CU11, 32 x 1 MiB download rows, a 16 MiB upload parameter, 500 `SELECT 1`
round trips, 20 new connections per iteration, one client connection, the driver's default TDS packet
size, 3 rounds of 5 measured iterations with 1 warmup, and every scenario and workload. Use `--quick`
for a smoke run and `--help` for the full option list.

Add `--concurrency 1,2,4,8` to repeat each scenario and workload with that many simultaneous client
connections. The levels are measured independently, so a sweep also includes one-client rows that
stay comparable with earlier runs. The report gets a concurrent-client scalability section with
aggregate throughput, per-client throughput, scaling relative to one client, latency and proxy CPU in
cores. For a sweep, `--round-summary median` is more robust than the default `best`: it reports the
median round instead of the fastest one, so a single lucky or unlucky round cannot distort a level.

The first run pulls the SQL Server image; subsequent runs start in about 10 seconds. The SQL Server
container, the proxy process and every client process are disposed when the run finishes.

## Scenarios

| Id | Client leg | Server leg |
| --- | --- | --- |
| `plaintext` | plaintext | plaintext |
| `tds7-client` | TDS 7.x TLS | plaintext |
| `strict-client` | TDS 8.0 strict | plaintext |
| `tds7-server` | plaintext | TDS 7.x TLS |
| `strict-server` | plaintext | TDS 8.0 strict |
| `tds7-both` | TDS 7.x TLS | TDS 7.x TLS |
| `strict-both` | TDS 8.0 strict | TDS 8.0 strict |
| `direct-plaintext` | direct to SQL Server, plaintext | n/a |
| `direct-strict` | direct to SQL Server, TDS 8.0 strict | n/a |

The direct scenarios skip the proxy and provide the SQL Server baseline. All proxy scenarios share
one SQL Server container and one generated certificate; the certificate's public part is passed to the
clients through `ServerCertificate`, and the private key is passed to the proxy process through a
temporary PKCS#12 file.

## Workloads

* `stream` — reads `--payload-rows` x `--payload-bytes` of `varbinary(max)` sequentially with
  `CommandBehavior.SequentialAccess`.
* `upload` — sends one `--upload-bytes` `varbinary(max)` parameter per query.
* `ping` — `--pings` sequential `SELECT 1` round trips.
* `connect` — `--connections` new connections (pooling off), each running `SELECT 1`.

The byte and operation counts above are per client: at `--concurrency N`, each client opens its own
connections and the workload is multiplied by N. Connection setup is measured separately, so the
timed window of a data workload starts after every client connection is open and warmed up.

## How the numbers are produced

The host process only orchestrates. It starts SQL Server, starts the proxy in a **separate process**
with `--serve`, then starts one client process per scenario/workload/concurrency level. The measured
window begins after the client has opened all of its connections and completed the warmups, and the
client waits for a `go` line so the window contains only the workload. With concurrency above one,
every worker waits on a shared gate before each iteration, so their timed windows start together and
the aggregate numbers describe the same interval. In a sweep, the order of the concurrency levels
rotates each round, so a slow period from thermal throttling or background host load is spread across
levels instead of being attributed to one.

Proxy CPU is `Process.TotalProcessorTime` of the proxy process across that window. Keeping the proxy in
its own process is deliberate: Testcontainers, Docker and the benchmark host have background threads
that would otherwise be counted as proxy CPU. Logging is captured only while the connection is
established, then switched off before the measured window. After the proxy starts, the host runs and
discards a `connect` warmup of 60 sequential connections followed by 80 connections at the highest
concurrency level through the first proxy scenario, so JIT, thread-pool, accept-loop and
concurrent-handshake warmup do not land in the first measured scenario.

Each workload runs several rounds on fresh connections. By default the best round is reported
(highest throughput, or lowest median latency); `--round-summary median` selects the median round
instead (the upper median for an even round count). Per-iteration medians are reported inside a
round, and the concurrency section also derives aggregate throughput from those per-iteration
medians.

## Caveats

* Loopback only. All concurrent connections are driven by one client process, which is cheaper and
  more reproducible than many processes but can itself become the bottleneck at high levels; the
  client CPU column is reported so that is visible. The SQL Server container is limited by Docker
  Desktop's VM, so it often saturates before the proxy does. Use the direct scenarios as the ceiling.
* Absolute CPU numbers include the .NET runtime's socket engine and GC, and vary with CPU frequency,
  Docker Desktop's VM and the host OS. Compare scenarios from the same run rather than across machines.
* The SQL Server image is pinned in `BenchmarkHost.SqlServerImage`; update it deliberately so runs stay
  comparable.
* `--payload-rows`, `--upload-bytes` and the round counts are command-line options so a longer run can
  trade time for confidence.

`--packet-size` is 0 by default, which leaves the client default unset. Microsoft.Data.SqlClient
requests 8000 bytes; the 4096-byte sensitivity run in `scratch/tds8-benchmark/sensitivity-4096.md`
shows that a smaller packet size roughly halves throughput, so pin the same value when comparing runs.

The first recorded results are in
[`project-docs/benchmarks/tds8-tls-2026-12-08.md`](../../project-docs/benchmarks/tds8-tls-2026-12-08.md).
