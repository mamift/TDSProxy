# Open GitHub issues: dependency removal and a default server project

Both issues are complete on branch `feature/server-app`; this document remains as the record of what was done and how it was verified. The two open GitHub issues at the time of writing were:

- [#2 Remove the following nuget dependencies](https://github.com/mamift/TDSProxy/issues/2) — replace log4net with Serilog; remove JetBrains.Annotations, delete its source, and turn on nullable reference types plus static null checking solution wide.
- [#3 Add a new proxy server project](https://github.com/mamift/TDSProxy/issues/3) — a default server implementation that reads its SQL Server targets and client connection settings from a configuration file, ships in a container for docker-based testing, and logs client connection metadata and timings.

Work happens on branch `feature/server-app`, on top of the merged `feature/modern-dotnet` line (PR #1).

## Issue #2 — dependency removal

### log4net to Serilog

- [x] Add `Serilog` (core, `Serilog.Sinks.Console`, `Serilog.Sinks.File`, `Serilog.Settings.Configuration`) and drop `log4net` from `TDSProtocol`, `TDSProxy`, `TDSProxyTests` and `TDSProxyBenchmarks`.
- [x] Convert every `log4net.ILog` field to a Serilog `ILogger` obtained through `Log.ForContext<T>()`, keeping the existing logger-name semantics.
- [x] Map the old `*Format` calls onto message templates (`InfoFormat` to `Information` and so on) and flip `log.Error(message, exception)` to Serilog's `log.Error(exception, message)`.
- [x] Replace `log4net.config` with a `serilog` section in `appsettings.json` for the proxy, keeping the rolling daily file and console behaviour.
- [x] Rewrite `LogCapture` (tests) and `BenchmarkLogCapture` (benchmarks) as Serilog sinks that keep the same filtering assertions.
- [x] Keep the `logs/log-yyyy.MM.dd.log` file layout so existing operational notes stay valid, or document the change.

### JetBrains.Annotations and nullable reference types

- [x] Delete `src/TDSProtocol/JetBrains.Annotations.cs` and `src/TDSProxy.Authentication/JetBrains.Annotations.cs`, and drop the `JetBrains.Annotations` package reference.
- [x] Remove the `[NotNull]`/`[CanBeNull]`/`[PublicAPI]`/`[UsedImplicitly]`/`[ContractAnnotation]` attributes from the source and express the same contract with nullable reference type annotations.
- [x] Enable `<Nullable>enable</Nullable>` solution wide (from `Directory.Build.props`) and fix the resulting warnings so the build stays clean.
- [x] Note that `[UsedImplicitly]` on configuration setters and `[PublicAPI]` on the public protocol surface do not need replacements: the setters are exercised through `System.Configuration` reflection and the assemblies have no external contract beyond their public API.

## Issue #3 — a default server project

- [x] New `src/TDSProxy.Server` project (generic host) that is the default way to run the proxy.
- [x] `appsettings.json` describing target SQL servers (host, port, server-leg encryption, certificate trust) as a list of listeners.
- [x] Client connection settings (bind address/port, client-leg certificate, `requireClientTds8`, allowed encryption) also driven by configuration.
- [x] Client connection logging with metadata only: remote endpoint, listener name, open time, close time, lifetime, outcome.
- [x] `Dockerfile` plus a compose file for docker-based testing against SQL Server containers.
- [x] Tests covering configuration binding and the open/close metadata log.
- [x] README and `PROJECT_STATE.md` updates.

## Order of work

Issue #2 first: the logging change touches every project, and the new server project in issue #3 wants Serilog and nullable-enabled code as its foundation.
