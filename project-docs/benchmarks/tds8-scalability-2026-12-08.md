# TDSProxy concurrent-client scalability benchmark (2026-12-08)

This document records the first concurrent-client measurement of TDSProxy. It extends the per-connection [two-leg TLS benchmark](tds8-tls-2026-12-08.md), which measured one connection at a time, and answers three questions: does the proxy scale as clients arrive, does the TLS mode matter at concurrency, and where is the bottleneck?

The short answer is that the proxy scales close to linearly for OLTP round trips: 4.04x to 4.32x at eight clients, essentially the same curve as a direct SQL Server connection (4.06x to 4.10x). At eight clients it sustains about 4,965 to 5,270 `SELECT 1` queries per second, 81% to 86% of the direct-plaintext baseline (and 92% of the direct-strict baseline for `strict-both`), with p50 latency rising from about 0.73-0.81 ms to 1.35-1.51 ms. TLS mode does not change the curve: all seven proxy scenarios are within 6% of each other at eight clients. Connection setup scales sub-linearly (2.6x to 3.1x) because SQL Server login dominates. Bulk download and upload are limited by the 2-vCPU SQL Server container, and their absolute numbers vary too much between runs to rank TLS modes; the scaling shape still follows the direct baselines. The proxy itself stays around 2.3-2.7 cores for download, 0.3-1.0 for upload and 1.6-2.1 for ping at eight clients on a 12-core host, so it is not the limiting component at this concurrency.

## Method

`src/TDSProxyBenchmarks` now accepts `--concurrency 1,2,4,8`. Each level is measured independently by a client process that opens that many connections; every worker has its own session and connection. Measured iterations are released through a shared gate so all workers start together, and the client reports aggregate bytes, operations, CPU and pooled latency samples. The host derives per-client throughput, scaling relative to the same scenario's one-client result, efficiency and proxy CPU in cores.

Several details keep the sweep comparable across levels:

* `--round-summary median` reports the median round rather than the best one, so a single lucky or unlucky round cannot dominate a level.
* The order of the concurrency levels rotates every round, so thermal throttling or background host load is spread across levels instead of being attributed to one.
* A discarded warmup runs 60 connections sequentially and 80 at the highest concurrency before measurement, covering JIT, thread-pool, accept-loop and concurrent-handshake warmup. A cold-start burst of 160 concurrent connections once failed during login, which is why the warmup stages sequential connections first.
* Per-iteration medians are used for aggregate throughput, so one slow iteration does not drag a level down.

Three complete runs were made:

| Item | Value |
| --- | --- |
| Host | M-Mac-mini-2018, 12 logical processors, macOS 15.8.3 (X64) |
| Runtime | .NET 10.0.13 |
| SQL Server | SQL Server 2025 (RTM-CU11) 17.0.5065.9, Linux container, `mcr.microsoft.com/mssql/server:2025-CU11-ubuntu-24.04` |
| Docker VM | 2 vCPUs, 11.68 GB assigned |
| Client | Microsoft.Data.SqlClient 8.0, `Pooling=false`, driver-default TDS packet size |
| Concurrency | 1, 2, 4, 8 client connections |
| Data run | 3 rounds x 6 iterations, 32 x 1 MiB download, 8 MiB upload, 300 pings, workloads `stream,upload,ping` |
| Ping confirmation | 5 rounds x 8 iterations, 300 pings, workload `ping` |
| Connect run | 3 rounds x 3 iterations, 10 new connections per iteration, workload `connect` |
| Scenario order | ascending (`plaintext` first) in every run; levels rotate within each round |

The SQL Server container is deliberately unchanged from earlier benchmarks. That keeps the numbers comparable, but it also caps the server at two vCPUs; at eight clients the container, not the proxy, is usually the bottleneck.

## Round-trip latency and throughput

The ping run is the cleanest scalability signal because each iteration is short enough that host drift is visible and long enough to average it. All seven proxy modes track each other closely.

| Scenario | 1 client (qps) | 2 clients | 4 clients | 8 clients | Scaling at 8 | p50 1 client (us) | p50 8 clients (us) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `plaintext` | 1292 | 2411 | 3531 | 5270 | 4.08x | 734.8 | 1349.9 |
| `tds7-client` | 1221 | 2177 | 3513 | 5029 | 4.12x | 796.1 | 1438.4 |
| `strict-client` | 1208 | 2193 | 3503 | 5221 | 4.32x | 807.7 | 1384.7 |
| `tds7-server` | 1188 | 2137 | 3522 | 5013 | 4.22x | 807.5 | 1477.5 |
| `strict-server` | 1195 | 2134 | 3477 | 4965 | 4.16x | 793.1 | 1462.4 |
| `tds7-both` | 1199 | 2181 | 3391 | 4982 | 4.15x | 804.5 | 1508.5 |
| `strict-both` | 1270 | 2286 | 3420 | 5126 | 4.04x | 772.7 | 1448.7 |
| `direct-plaintext` | 1498 | 2841 | 4245 | 6146 | 4.10x | 656.8 | 1217.1 |
| `direct-strict` | 1371 | 2582 | 3907 | 5573 | 4.06x | 708.8 | 1298.1 |

The proxy reaches about 4.1x at eight clients, matching the direct baseline's 4.06-4.10x. Its share of direct throughput stays at 86% at both one and eight clients for `plaintext` (1292/1498 and 5270/6146), and is 83% of direct-plaintext for `strict-both` (5126/6146) or 92% of `direct-strict` (5126/5573) when the comparison gives SQL Server the same TLS work. TLS mode is irrelevant to the scaling shape: at eight clients the spread from the fastest proxy mode (`plaintext`, 5270 qps) to the slowest (`strict-server`, 4965 qps) is 5.8%, smaller than the differences between rounds in earlier single-client runs. `strict-both` and `tds7-both` are within 2.9% of each other, confirming the earlier finding that the number of TLS sessions, not the TDS version, is what costs.

Latency grows with concurrency on every path. At eight clients, proxy p50 is 1.35-1.51 ms versus 1.22 ms direct, an 11% to 24% penalty; the direct baseline itself rises from 0.66 ms to 1.22 ms as the two-vCPU SQL Server queues the work. The proxy's per-query CPU cost falls from 571 us at one client to 382 us at eight for `plaintext` (585 to 421 us for `strict-both`), and its CPU use plateaus at roughly 1.6-2.1 cores. That shape - falling cost per unit of work with a flat core count - means the proxy is amortising fixed per-connection overhead, not saturating.

## Connection setup

Connection setup is dominated by SQL Server login, so it scales much less than the query workload. The proxy and direct baselines follow the same curve.

| Scenario | 1 client (conn/s) | 2 clients | 4 clients | 8 clients | Scaling at 8 | Proxy CPU (ms/connect, 1 client) | Proxy CPU (cores, 8 clients) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `plaintext` | 9.9 | 13.8 | 17.9 | 26.1 | 2.64x | 5.4 | 0.15 |
| `tds7-client` | 9.7 | 13.6 | 17.1 | 26.1 | 2.70x | 6.1 | 0.14 |
| `strict-client` | 9.8 | 12.2 | 20.1 | 29.4 | 2.99x | 6.4 | 0.19 |
| `tds7-server` | 9.7 | 11.0 | 18.2 | 26.5 | 2.74x | 8.0 | 0.25 |
| `strict-server` | 9.4 | 13.1 | 18.7 | 28.7 | 3.06x | 7.9 | 0.27 |
| `tds7-both` | 9.6 | 10.9 | 17.8 | 26.8 | 2.80x | 7.8 | 0.25 |
| `strict-both` | 9.2 | 10.9 | 19.2 | 27.7 | 3.00x | 9.1 | 0.28 |
| `direct-plaintext` | 10.6 | 11.4 | 20.2 | 31.3 | 2.96x | - | - |
| `direct-strict` | 10.6 | 14.4 | 22.5 | 32.8 | 3.11x | - | - |

At one client, a proxy connection costs 9.2-9.9 per second (101-108 ms) versus 10.6 per second (94.5 ms) direct, consistent with the earlier benchmark's 95-101 ms. At eight clients the proxy reaches 26.1-29.4 per second, 85% to 90% of the direct range, and the two-leg modes are no slower than the single-leg ones beyond noise. The two-client row is the noisiest part of the table: even the direct plaintext baseline reaches only 1.08x in this run, and an earlier connect run had 1.37x. Do not read the two-client dips in the both-leg rows as a TLS-specific effect; they coincide with the same flat region in the direct baseline.

Connection setup is thus a login-bound workload. TLS adds about 2-7% to connection time at one client (101 ms plaintext versus 103-108 ms with a server-leg or both-leg TLS connection) and 5-9 ms of proxy CPU; at eight clients the pattern is the same. The absolute cost is still dominated by SQL Server authentication, so pooling remains the effective optimisation.

## Download and upload

Bulk throughput at eight clients is limited by the SQL Server container, not by the proxy. The same-run direct baselines show why: a direct plaintext connection scales 7.1x from one to eight clients, while a direct strict connection (SQL Server terminating TLS itself) scales only 2.2x. The proxy's plaintext and strict-both curves follow the same shape.

| Scenario | 1 client (MiB/s) | 8 clients (MiB/s) | Scaling at 8 | Proxy CPU (cores, 8 clients) |
| --- | ---: | ---: | ---: | ---: |
| `plaintext` download | 117.7 | 602.2 | 5.11x | 2.33 |
| `strict-both` download | 75.8 | 199.8 | 2.64x | 2.41 |
| `direct-plaintext` download | 109.3 | 775.9 | 7.10x | client 2.14 |
| `direct-strict` download | 96.0 | 214.5 | 2.23x | client 1.44 |
| `plaintext` upload | 147.2 | 200.9 | 1.37x | 0.30 |
| `strict-both` upload | 97.6 | 195.7 | 2.00x | 1.03 |
| `direct-plaintext` upload | 148.0 | 304.4 | 2.06x | client 0.91 |
| `direct-strict` upload | 122.2 | 217.2 | 1.78x | client 0.91 |

Two conclusions survive the noise. First, server-leg TLS throughput is capped by SQL Server's own TLS termination: the direct strict baseline scales no better than `strict-both`, so the proxy is not adding the ceiling. Second, the proxy's CPU stays near 2.3-2.7 cores for download and 0.3-1.0 for upload even at eight clients, while CPU per MiB falls two- to four-fold as concurrency rises; the proxy has substantial headroom on a 12-core host.

The absolute download and upload numbers in this section are indicative only. The data run's one-client `strict-client` row, for example, measured 85.3 MiB/s, while the earlier per-connection benchmark measured 120.9 MiB/s for the same scenario; a repeat of the first sweep saw direct plaintext at 166-176 MiB/s one-client, while this run saw 109.3. SQL Server's plan and the two-vCPU Docker VM dominate these measurements. Use the per-connection benchmark for TLS cost and this document for scaling shape.

## Interpretation and recommendation

* **OLTP concurrency is not a problem.** The proxy handles eight concurrent query clients at about 4.1x one-client throughput, delivering 81-86% of a direct connection's rate with an 11-24% p50 latency penalty. Nothing in the TLS mode changes that: client-leg, server-leg, 7.x and strict all land within about 6% at eight clients.
* **Do not size the proxy from bulk throughput in this setup.** The Docker SQL Server container's two vCPUs and its TLS stack are the ceiling. The proxy uses roughly 2.5 of the host's 12 cores at eight download clients and less than one core for upload, so more clients need a larger SQL Server, not a larger proxy.
* **Connection-heavy workloads remain login-bound.** Pooling, faster authentication and fewer new connections matter far more than `serverEncryption`. At eight clients the proxy sustains about 26-29 new connections per second versus 31-33 direct.
* **Keep the existing encryption recommendation.** `serverEncryption="optional"` remains the default for trusted proxy-to-server links; `strict` is performance-neutral when both legs must be encrypted. The concurrency results reinforce the earlier finding that the second TLS session is the cost, not the TDS version.

## Caveats and next steps

* Docker Desktop is limited to 2 vCPUs and 11.68 GB in this environment. Eight clients already saturate SQL Server for download, so the proxy's true knee is not measured. A 16-32 client sweep on a larger Docker VM (or a native SQL Server) is the next step.
* One client process drives all connections in a level. Client CPU reaches up to 2.2 cores for proxy download and 2.9 for direct ping at eight clients, comfortably below the host's 12, but a many-process generator would remove any doubt.
* Loopback only; no network latency. The absolute rates are not capacity numbers for a real network.
* Download and upload vary by 20-50% between runs on this machine. The ping run was repeated with five rounds and eight iterations to confirm its curve; the bulk numbers were not.
* A TLS 1.2-only server scenario and MARS under concurrent load are still untested. MARS is covered functionally, but not in this benchmark.
* The benchmark's `scratch/` reports are git-ignored. Reproduce with:

```bash
dotnet run -c Release --project src/TDSProxyBenchmarks -- --concurrency 1,2,4,8 --rounds 5 --round-summary median --iterations 8 --pings 300 --workloads ping --output ping.md
dotnet run -c Release --project src/TDSProxyBenchmarks -- --concurrency 1,2,4,8 --rounds 3 --round-summary median --iterations 3 --connections 10 --workloads connect --output connect.md
dotnet run -c Release --project src/TDSProxyBenchmarks -- --concurrency 1,2,4,8 --rounds 3 --round-summary median --iterations 6 --payload-rows 32 --payload-bytes 1048576 --upload-bytes 8388608 --pings 300 --workloads stream,upload,ping --output data.md
```
