using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using DotNet.Testcontainers.Configurations;
using Testcontainers.MsSql;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// Starts one SQL Server 2025 container and a proxy process per run, then drives one client process
	/// per measured workload. The proxy's CPU time comes from the proxy process itself, which contains
	/// only TDSProxy; Testcontainers, Docker and the benchmark host do not contribute to it.
	/// </summary>
	internal static class BenchmarkHost
	{
		private const string SqlServerImage = "mcr.microsoft.com/mssql/server:2025-CU11-ubuntu-24.04";
		private const string LoginName = "tdsproxy_bench";
		private const string LoginPassword = "TdsProxy!Bench2026";
		private const string SaPassword = "TdsProxy!Bench2026Strong";
		private const string CertificatePassword = "tdsproxy-benchmark";
		private const string PayloadTable = "dbo.tdsproxy_bench_payload";

		public static async Task<int> RunAsync(BenchmarkOptions options)
		{
			var scenarios = ResolveScenarios(options);
			var workloads = options.Workloads;
			foreach (var workload in workloads)
				if (workload != "stream" && workload != "upload" && workload != "ping" && workload != "connect" && workload != "idle")
					throw new ArgumentException($"Unknown workload '{workload}'; expected stream, upload, ping or connect.");

			options.User ??= LoginName;
			options.Password ??= LoginPassword;
			var certificate = TestCertificate.CreateServerCertificate();
			var certificatePath = Path.Combine(Path.GetTempPath(), "tdsproxy-bench-" + Guid.NewGuid().ToString("N") + ".cer");
			var privateKeyPath = Path.Combine(Path.GetTempPath(), "tdsproxy-bench-" + Guid.NewGuid().ToString("N") + ".pfx");
			File.WriteAllBytes(certificatePath, certificate.RawData);
			File.WriteAllBytes(privateKeyPath, certificate.Export(X509ContentType.Pkcs12, CertificatePassword));
			options.ServerCertificate = certificatePath;

			PrintEnvironment(options, scenarios, workloads);

			MsSqlContainer sqlServer = null;
			BenchmarkProxyProcess proxy = null;
			try
			{
				Console.WriteLine("Starting SQL Server 2025 ...");
				sqlServer = await StartSqlServerAsync(certificate).ConfigureAwait(false);
				var sqlServerPort = sqlServer.GetMappedPublicPort(MsSqlBuilder.MsSqlPort);
				await CreateLoginAsync(sqlServer).ConfigureAwait(false);
				await CreatePayloadAsync(sqlServer, options).ConfigureAwait(false);
				var sqlServerVersion = await PrintSqlServerInfoAsync(sqlServer).ConfigureAwait(false);

				proxy = await BenchmarkProxyProcess.StartAsync(privateKeyPath, CertificatePassword, sqlServerPort,
					scenarios.Where(scenario => scenario.UsesProxy)).ConfigureAwait(false);
				Console.WriteLine("Proxy:");
				foreach (var scenario in scenarios.Where(scenario => scenario.UsesProxy))
				{
					scenario.ProxyPort = proxy.Ports[scenario.Id];
					Console.WriteLine($"  {scenario.Id,-16} 127.0.0.1:{scenario.ProxyPort} (serverEncryption={scenario.ServerEncryption.Value.ToString().ToLowerInvariant()})");
				}
				Console.WriteLine();

				var warmupScenario = scenarios.First(scenario => scenario.UsesProxy);
				Console.Write($"Warming up the proxy via {warmupScenario.Id} ... ");
				await RunWarmupAsync(warmupScenario, 1,
					options.CreateWarmupOptions(1, BenchmarkOptions.WarmupSequentialConnections), sqlServerPort).ConfigureAwait(false);
				var warmupConcurrency = options.ConcurrencyLevels.Max();
				if (warmupConcurrency > 1)
					await RunWarmupAsync(warmupScenario, warmupConcurrency,
						options.CreateWarmupOptions(warmupConcurrency, BenchmarkOptions.WarmupConcurrentConnections), sqlServerPort).ConfigureAwait(false);
				Console.WriteLine("done");
				Console.WriteLine();

				var results = new List<BenchmarkResult>();
				var rounds = Math.Max(1, options.Rounds);
				var levels = options.ConcurrencyLevels;
				foreach (var scenario in scenarios)
				foreach (var workload in workloads)
				{
					var measured = levels.ToDictionary(level => level, _ => new List<BenchmarkResult>(rounds));
					// Rotate the level order each round so a slow period (thermal throttling, background
					// load) lands on every level instead of only the one that happened to run then.
					for (var round = 0; round < rounds; round++)
					for (var slot = 0; slot < levels.Count; slot++)
					{
						var concurrency = levels[(slot + round) % levels.Count];
						measured[concurrency].Add(
							await MeasureAsync(scenario, workload, concurrency, options, sqlServerPort, proxy).ConfigureAwait(false));
					}
					foreach (var concurrency in levels)
						results.Add(SelectRound(measured[concurrency], workload, options.RoundSummary));
				}

				var report = BuildReport(options, scenarios, workloads, results, sqlServerVersion);
				Console.WriteLine();
				Console.WriteLine(report);
				if (!string.IsNullOrEmpty(options.OutputPath))
				{
					var outputPath = Path.GetFullPath(options.OutputPath);
					var directory = Path.GetDirectoryName(outputPath);
					if (!string.IsNullOrEmpty(directory))
						Directory.CreateDirectory(directory);
					File.WriteAllText(outputPath, report);
					Console.WriteLine($"Report written to {outputPath}");
				}

				return 0;
			}
			finally
			{
				if (proxy != null)
					await proxy.DisposeAsync().ConfigureAwait(false);
				if (sqlServer != null)
					await sqlServer.DisposeAsync().ConfigureAwait(false);
				certificate.Dispose();
				TryDelete(certificatePath);
				TryDelete(privateKeyPath);
			}
		}

		private static IReadOnlyList<BenchmarkScenario> ResolveScenarios(BenchmarkOptions options)
		{
			var scenarios = new List<BenchmarkScenario>();
			var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
			foreach (var id in options.Scenarios)
			{
				if (!seen.Add(id))
					continue;
				scenarios.Add(BenchmarkScenario.Find(id));
			}

			if (!scenarios.Any(scenario => scenario.UsesProxy))
				throw new ArgumentException("At least one proxy scenario is required; the direct scenarios need a through-proxy baseline.");
			return scenarios;
		}

		private static void PrintEnvironment(BenchmarkOptions options, IReadOnlyList<BenchmarkScenario> scenarios,
		                                     IReadOnlyList<string> workloads)
		{
			Console.WriteLine("TDSProxy TLS benchmark");
			Console.WriteLine($"  Date:      {DateTimeOffset.Now:O}");
			Console.WriteLine($"  Machine:   {Environment.MachineName}, {Environment.ProcessorCount} logical processors");
			Console.WriteLine($"  OS:        {RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})");
			Console.WriteLine($"  Runtime:   {RuntimeInformation.FrameworkDescription}");
			Console.WriteLine($"  Image:     {SqlServerImage}");
			Console.WriteLine($"  Dataset:   {options.PayloadRows} x {options.PayloadBytes} byte rows, {options.UploadBytes} byte upload, {options.Pings} pings, {options.Connections} connections");
			Console.WriteLine($"  Packet:    {(options.PacketSize > 0 ? $"{options.PacketSize} bytes" : "driver default")}");
			Console.WriteLine($"  Iterations: {options.Rounds} round(s) x {options.Iterations} measured, {options.Warmups} warmup");
			Console.WriteLine($"  Concurrency: {string.Join(", ", options.ConcurrencyLevels)} client(s)");
			Console.WriteLine($"  Workloads: {string.Join(", ", workloads)}");
			Console.WriteLine($"  Scenarios: {string.Join(", ", scenarios.Select(scenario => scenario.Id))}");
			Console.WriteLine();
		}

		private static async Task<MsSqlContainer> StartSqlServerAsync(X509Certificate2 certificate)
		{
			MsSqlContainer container = null;
			try
			{
#pragma warning disable CS0618 // Testcontainers 4.17 suggests a resource-mapping overload it does not ship yet.
				container = new MsSqlBuilder(SqlServerImage)
					.WithPassword(SaPassword)
					.WithPortBinding(MsSqlBuilder.MsSqlPort, true)
					.WithResourceMapping(CreateCertificatePem(certificate), "/var/opt/mssql/certs/server.crt", 10001, 10001,
						UnixFileModes.UserRead | UnixFileModes.GroupRead | UnixFileModes.OtherRead)
					.WithResourceMapping(CreatePrivateKeyPem(certificate), "/var/opt/mssql/certs/server.key", 10001, 10001,
						UnixFileModes.UserRead | UnixFileModes.GroupRead)
					.WithResourceMapping(CreateMsSqlConf(), "/var/opt/mssql/mssql.conf", 10001, 10001,
						UnixFileModes.UserRead | UnixFileModes.UserWrite)
					.Build();
#pragma warning restore CS0618

				await container.StartAsync().ConfigureAwait(false);
				return container;
			}
			catch
			{
				if (container != null)
					await container.DisposeAsync().ConfigureAwait(false);
				throw;
			}
		}

		private static async Task CreateLoginAsync(MsSqlContainer sqlServer)
		{
			await sqlServer.ExecScriptAsync(
				$"IF NOT EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'{LoginName}') CREATE LOGIN [{LoginName}] WITH PASSWORD = '{LoginPassword}', CHECK_POLICY = OFF;").ConfigureAwait(false);
		}

		private static async Task CreatePayloadAsync(MsSqlContainer sqlServer, BenchmarkOptions options)
		{
			var script = $@"
SET NOCOUNT ON;
IF OBJECT_ID(N'{PayloadTable}', N'U') IS NULL
BEGIN
	CREATE TABLE {PayloadTable}
	(
		id int NOT NULL CONSTRAINT PK_tdsproxy_bench_payload PRIMARY KEY,
		payload varbinary(max) NOT NULL
	);
	INSERT INTO {PayloadTable} (id, payload)
	SELECT TOP ({options.PayloadRows})
	       ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) - 1,
	       CONVERT(varbinary(max), REPLICATE(CAST('B' AS varchar(max)), {options.PayloadBytes}))
	FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b;
END;
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'{LoginName}')
	CREATE USER [{LoginName}] FOR LOGIN [{LoginName}];
GRANT SELECT ON {PayloadTable} TO [{LoginName}];
";
			await sqlServer.ExecScriptAsync(script).ConfigureAwait(false);
		}

		private static async Task<string> PrintSqlServerInfoAsync(MsSqlContainer sqlServer)
		{
			var sqlCmd = await sqlServer.GetSqlCmdFilePathAsync().ConfigureAwait(false);
			var result = await sqlServer.ExecAsync(new[]
			{
				sqlCmd,
				"-S", "localhost",
				"-U", "sa",
				"-P", SaPassword,
				"-C",
				"-d", "master",
				"-h", "-1",
				"-W",
				"-Q", $"SET NOCOUNT ON; SELECT @@VERSION; SELECT COUNT_BIG(*), SUM(CONVERT(bigint, DATALENGTH(payload))) FROM {PayloadTable};"
			}).ConfigureAwait(false);
			var output = (result.Stdout ?? string.Empty).Trim();
			Console.WriteLine($"SQL Server: {output}");
			return output;
		}

		private static async Task<BenchmarkResult> MeasureAsync(BenchmarkScenario scenario, string workload,
		                                                        int concurrency, BenchmarkOptions options,
		                                                        int sqlServerPort, BenchmarkProxyProcess proxy)
		{
			Console.Write($"[{scenario.Id,-16}] {workload,-8} x{concurrency} warmup... ");
			if (scenario.UsesProxy)
				await proxy.StartCaptureAsync().ConfigureAwait(false);

			BenchmarkChildProcess child = null;
			string clientLeg = "n/a";
			string serverLeg = "n/a";
			IReadOnlyList<string> messages = Array.Empty<string>();
			try
			{
				child = await BenchmarkChildProcess.StartAsync(scenario, workload, concurrency, options, sqlServerPort).ConfigureAwait(false);
				if (scenario.UsesProxy)
				{
					messages = await proxy.GetLogsAsync().ConfigureAwait(false);
					clientLeg = DescribeClientLeg(messages);
					serverLeg = DescribeServerLeg(messages);
				}
			}
			catch
			{
				if (scenario.UsesProxy)
				{
					try
					{
						await proxy.GetLogsAsync().ConfigureAwait(false);
					}
					catch (Exception)
					{
						// Keep the original failure; the proxy may already be gone.
					}
				}
				if (child != null)
					await child.DisposeAsync().ConfigureAwait(false);
				throw;
			}

			if (scenario.UsesProxy && (clientLeg == "unknown" || serverLeg == "unknown"))
			{
				Console.WriteLine();
				Console.WriteLine($"WARNING: could not determine the legs for {scenario.Id}/{workload}.");
				foreach (var message in messages)
					Console.WriteLine("  " + message);
			}

			try
			{
				Console.Write("measure... ");
				var cpuBefore = scenario.UsesProxy ? proxy.TotalProcessorTime : TimeSpan.Zero;
				var json = await child.RunAsync().ConfigureAwait(false);
				var proxyCpuMs = scenario.UsesProxy
					? (proxy.TotalProcessorTime - cpuBefore).TotalMilliseconds
					: double.NaN;
				var result = ParseResult(scenario, workload, concurrency, json, proxyCpuMs, clientLeg, serverLeg);
				Console.WriteLine($"done ({DescribeSummary(result)})");
				return result;
			}
			finally
			{
				await child.DisposeAsync().ConfigureAwait(false);
			}
		}

		private static async Task RunWarmupAsync(BenchmarkScenario scenario, int concurrency, BenchmarkOptions options,
		                                         int sqlServerPort)
		{
			await using var child = await BenchmarkChildProcess.StartAsync(scenario, "connect", concurrency, options, sqlServerPort)
				.ConfigureAwait(false);
			await child.RunAsync().ConfigureAwait(false);
		}

		private static BenchmarkResult SelectRound(IReadOnlyList<BenchmarkResult> results, string workload,
		                                           string summary)
		{
			if (results.Count == 1 || summary == "best")
				return SelectBest(results, workload);

			// Median (upper median for an even round count) by the same workload-specific metric as
			// SelectBest, so a single outlier cannot flatter or spoil a concurrency level.
			var ordered = workload == "stream" || workload == "upload"
				? results.OrderByDescending(result => result.MedianThroughputMegabytesPerSecond)
					.ThenBy(result => double.IsNaN(result.ProxyCpuMs) ? 0 : result.ProxyCpuMs)
					.ToArray()
				: results.OrderBy(result => result.MedianMillisecondsPerOperation)
					.ThenBy(result => double.IsNaN(result.ProxyCpuMs) ? 0 : result.ProxyCpuMs)
					.ToArray();
			return ordered[ordered.Length / 2];
		}

		private static BenchmarkResult SelectBest(IReadOnlyList<BenchmarkResult> results, string workload) =>
			workload == "stream" || workload == "upload"
				? results.OrderByDescending(result => result.MedianThroughputMegabytesPerSecond)
					.ThenBy(result => double.IsNaN(result.ProxyCpuMs) ? 0 : result.ProxyCpuMs)
					.First()
				: results.OrderBy(result => result.MedianMillisecondsPerOperation)
					.ThenBy(result => double.IsNaN(result.ProxyCpuMs) ? 0 : result.ProxyCpuMs)
					.First();

		private static string DescribeClientLeg(IReadOnlyList<string> messages)
		{
			if (messages.Any(message => message.Contains("using TDS 8.0 strict handshake")))
				return "strict (TLS)";
			var preLogin = messages.FirstOrDefault(message => message.Contains("Forwarding PreLogin response"));
			if (preLogin == null)
				return "unknown";
			if (preLogin.Contains("Encryption = On") || preLogin.Contains("Encryption = Required"))
				return "TDS 7.x TLS";
			if (preLogin.Contains("Encryption = Off") || preLogin.Contains("Encryption = NotSupported"))
				return "plaintext";
			return "unknown";
		}

		private static string DescribeServerLeg(IReadOnlyList<string> messages)
		{
			if (messages.Any(message => message.Contains("Established TDS 8.0 strict TLS session with server")))
				return "strict (TLS)";
			if (messages.Any(message => message.Contains("Established TDS 7.x TLS session with server")))
				return "TDS 7.x TLS";
			return "plaintext";
		}

		private static BenchmarkResult ParseResult(BenchmarkScenario scenario, string workload, int concurrency,
		                                           string json, double proxyCpuMs, string clientLeg, string serverLeg)
		{
			using var document = JsonDocument.Parse(json);
			var root = document.RootElement;
			var elapsed = ReadDoubleArray(root.GetProperty("elapsedMs"));
			var clientCpu = ReadDoubleArray(root.GetProperty("clientCpuMs"));
			var bytes = root.GetProperty("bytes").GetInt64();
			var operations = root.GetProperty("operations").GetInt64();
			var wallMs = root.TryGetProperty("wallMs", out var wallElement) ? wallElement.GetDouble() : elapsed.Sum();
			var latency = root.TryGetProperty("latencyMicros", out var latencyElement)
				? ReadDoubleArray(latencyElement)
				: Array.Empty<double>();
			return new BenchmarkResult(scenario, workload, concurrency, clientLeg, serverLeg, proxyCpuMs, wallMs,
				elapsed, clientCpu, bytes, operations, latency);
		}

		private static double[] ReadDoubleArray(JsonElement element) =>
			element.EnumerateArray().Select(value => value.GetDouble()).ToArray();

		private static string DescribeSummary(BenchmarkResult result) =>
			result.Workload switch
			{
				"stream" => result.Concurrency > 1
					? $"{Format(result.AggregateMegabytesPerSecond, "0.0")} MiB/s aggregate ({Format(result.PerClientMegabytesPerSecond, "0.0")} MiB/s/client), proxy {Format(result.ProxyCpuMsPerMegabyte, "0.00")} ms/MiB"
					: $"{Format(result.MedianThroughputMegabytesPerSecond, "0.0")} MiB/s, proxy {Format(result.ProxyCpuMsPerMegabyte, "0.00")} ms/MiB",
				"upload" => result.Concurrency > 1
					? $"{Format(result.AggregateMegabytesPerSecond, "0.0")} MiB/s aggregate ({Format(result.PerClientMegabytesPerSecond, "0.0")} MiB/s/client), proxy {Format(result.ProxyCpuMsPerMegabyte, "0.00")} ms/MiB"
					: $"{Format(result.MedianThroughputMegabytesPerSecond, "0.0")} MiB/s, proxy {Format(result.ProxyCpuMsPerMegabyte, "0.00")} ms/MiB",
				"ping" => result.Concurrency > 1
					? $"{Format(result.AggregateOperationsPerSecond, "0")} queries/s aggregate, p50 {Format(result.MedianLatencyMicroseconds, "0.0")} us, proxy {Format(result.ProxyCpuMicrosecondsPerOperation, "0.0")} us/query"
					: $"{Format(result.MedianMicrosecondsPerOperation, "0.0")} us/query, proxy {Format(result.ProxyCpuMicrosecondsPerOperation, "0.0")} us/query",
				"connect" => result.Concurrency > 1
					? $"{Format(result.AggregateOperationsPerSecond, "0.0")} connections/s aggregate, proxy {Format(result.ProxyCpuMillisecondsPerOperation, "0.0")} ms/connect"
					: $"{Format(result.MedianMillisecondsPerOperation, "0.0")} ms/connect, proxy {Format(result.ProxyCpuMillisecondsPerOperation, "0.0")} ms/connect",
				"idle" => $"host CPU {Format(result.ProxyCpuMs, "0.0")} ms over {Format(result.MedianElapsedMs, "0.0")} ms",
				_ => string.Empty
			};

		private static string BuildReport(BenchmarkOptions options, IReadOnlyList<BenchmarkScenario> scenarios,
		                                  IReadOnlyList<string> workloads, IReadOnlyList<BenchmarkResult> results,
		                                  string sqlServerVersion)
		{
			var report = new StringBuilder();
			report.AppendLine("### Benchmark setup");
			report.AppendLine();
			report.AppendLine($"- Date: {DateTimeOffset.Now:O}");
			report.AppendLine($"- Machine: {Environment.MachineName}, {Environment.ProcessorCount} logical processors");
			report.AppendLine($"- OS: {RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})");
			report.AppendLine($"- Runtime: {RuntimeInformation.FrameworkDescription}");
			report.AppendLine($"- SQL Server image: `{SqlServerImage}`");
			report.AppendLine($"- SQL Server version: `{sqlServerVersion.Replace("\r", " ").Replace("\n", " | ")}`");
			report.AppendLine($"- Download: {options.PayloadRows} rows x {FormatBytes(options.PayloadBytes)} = {FormatBytes((long)options.PayloadRows * options.PayloadBytes)} per iteration, read sequentially with `CommandBehavior.SequentialAccess`.");
			report.AppendLine($"- Upload: one {FormatBytes(options.UploadBytes)} `varbinary(max)` parameter per query.");
			report.AppendLine($"- Ping: {options.Pings} sequential `SELECT 1` round trips per iteration.");
			report.AppendLine($"- Connect: {options.Connections} new connections per iteration (pooling off), each running `SELECT 1`.");
			report.AppendLine(options.PacketSize > 0
				? $"- TDS packet size: {options.PacketSize} bytes, requested on every connection so packet framing is comparable across scenarios."
				: "- TDS packet size: the driver default, so packet framing follows the client rather than a fixed value.");
			report.AppendLine($"- Method: {options.Rounds} round(s) per workload and concurrency level; each round opens fresh connection(s), runs {options.Warmups} warmup iteration(s) before the measured window and reports the median of {options.Iterations} measured iterations. The {options.RoundSummary} round by throughput or latency is shown. Proxy CPU is the proxy process's CPU time during the measured window, with logging off; client CPU is the client process's own CPU time. A discarded connect warmup ({BenchmarkOptions.WarmupSequentialConnections} sequential then {BenchmarkOptions.WarmupConcurrentConnections} at the highest concurrency level) through the first proxy scenario warms the proxy before measurement. Concurrency levels are rotated across rounds so a slow period affects them equally.");
			report.AppendLine($"- Concurrency: {string.Join(", ", options.ConcurrencyLevels)} client connection(s); each client process opens its own connections and the measured iterations start together across all of them.");
			report.AppendLine($"- Scenarios: {string.Join(", ", scenarios.Select(scenario => $"`{scenario.Id}`"))}.");
			report.AppendLine($"- Workloads: {string.Join(", ", workloads)}.");
			report.AppendLine();
			if (options.ConcurrencyLevels.Any(level => level > 1))
				report.AppendLine("The tables below use the one-client results so they remain comparable with earlier runs; the concurrency sweep is reported in the last section.");
			report.AppendLine();

			AppendDownloadTable(report, results);
			AppendUploadTable(report, results);
			AppendPingTable(report, results);
			AppendConnectTable(report, results);
			AppendCpuTable(report, scenarios, results);
			AppendComparisons(report, results);
			AppendScalability(report, results);
			return report.ToString();
		}

		private static void AppendDownloadTable(StringBuilder report, IReadOnlyList<BenchmarkResult> results)
		{
			report.AppendLine("### Download throughput");
			report.AppendLine();
			report.AppendLine("| Scenario | Client leg | Server leg | MiB/s | Proxy CPU (ms/MiB) | Client CPU (ms/MiB) |");
			report.AppendLine("|---|---|---|---:|---:|---:|");
			foreach (var result in results.Where(result => result.Workload == "stream" && result.Concurrency == 1))
				report.AppendLine(ThroughputRow(result));
			report.AppendLine();
		}

		private static void AppendUploadTable(StringBuilder report, IReadOnlyList<BenchmarkResult> results)
		{
			report.AppendLine("### Upload throughput");
			report.AppendLine();
			report.AppendLine("| Scenario | Client leg | Server leg | MiB/s | Proxy CPU (ms/MiB) | Client CPU (ms/MiB) |");
			report.AppendLine("|---|---|---|---:|---:|---:|");
			foreach (var result in results.Where(result => result.Workload == "upload" && result.Concurrency == 1))
				report.AppendLine(ThroughputRow(result));
			report.AppendLine();
		}

		private static string ThroughputRow(BenchmarkResult result) =>
			$"| {result.Scenario.Id} | {result.ClientLeg} | {result.ServerLeg} | " +
			$"{Format(result.MedianThroughputMegabytesPerSecond, "0.0")} | " +
			$"{Format(result.Scenario.UsesProxy ? result.ProxyCpuMsPerMegabyte : double.NaN, "0.00")} | " +
			$"{Format(result.ClientCpuMsPerMegabyte, "0.00")} |";

		private static void AppendPingTable(StringBuilder report, IReadOnlyList<BenchmarkResult> results)
		{
			report.AppendLine("### Round-trip latency");
			report.AppendLine();
			report.AppendLine("| Scenario | Client leg | Server leg | Median (us) | p95 (us) | Proxy CPU (us/query) | Client CPU (us/query) |");
			report.AppendLine("|---|---|---|---:|---:|---:|---:|");
			foreach (var result in results.Where(result => result.Workload == "ping" && result.Concurrency == 1))
				report.AppendLine(
					$"| {result.Scenario.Id} | {result.ClientLeg} | {result.ServerLeg} | " +
					$"{Format(result.MedianMicrosecondsPerOperation, "0.0")} | " +
					$"{Format(result.P95LatencyMicroseconds, "0.0")} | " +
					$"{Format(result.Scenario.UsesProxy ? result.ProxyCpuMicrosecondsPerOperation : double.NaN, "0.0")} | " +
					$"{Format(result.ClientCpuMicrosecondsPerOperation, "0.0")} |");
			report.AppendLine();
		}

		private static void AppendConnectTable(StringBuilder report, IReadOnlyList<BenchmarkResult> results)
		{
			report.AppendLine("### Connection setup");
			report.AppendLine();
			report.AppendLine("| Scenario | Client leg | Server leg | Median (ms/connect) | Proxy CPU (ms/connect) | Client CPU (ms/connect) |");
			report.AppendLine("|---|---|---|---:|---:|---:|");
			foreach (var result in results.Where(result => result.Workload == "connect" && result.Concurrency == 1))
				report.AppendLine(
					$"| {result.Scenario.Id} | {result.ClientLeg} | {result.ServerLeg} | " +
					$"{Format(result.MedianMillisecondsPerOperation, "0.0")} | " +
					$"{Format(result.Scenario.UsesProxy ? result.ProxyCpuMillisecondsPerOperation : double.NaN, "0.0")} | " +
					$"{Format(result.ClientCpuMillisecondsPerOperation, "0.0")} |");
			report.AppendLine();
		}

		private static void AppendCpuTable(StringBuilder report, IReadOnlyList<BenchmarkScenario> scenarios,
		                                   IReadOnlyList<BenchmarkResult> results)
		{
			report.AppendLine("### Proxy CPU across workloads");
			report.AppendLine();
			report.AppendLine("| Scenario | Download (ms/MiB) | Upload (ms/MiB) | Ping (us/query) | Connect (ms/connection) |");
			report.AppendLine("|---|---:|---:|---:|---:|");
			foreach (var scenario in scenarios)
			{
				var byWorkload = results.Where(result => result.Scenario.Id == scenario.Id && result.Concurrency == 1).ToDictionary(result => result.Workload);
				report.AppendLine(
					$"| {scenario.Id} | " +
					$"{Format(byWorkload.TryGetValue("stream", out var stream) && scenario.UsesProxy ? stream.ProxyCpuMsPerMegabyte : double.NaN, "0.00")} | " +
					$"{Format(byWorkload.TryGetValue("upload", out var upload) && scenario.UsesProxy ? upload.ProxyCpuMsPerMegabyte : double.NaN, "0.00")} | " +
					$"{Format(byWorkload.TryGetValue("ping", out var ping) && scenario.UsesProxy ? ping.ProxyCpuMicrosecondsPerOperation : double.NaN, "0.0")} | " +
					$"{Format(byWorkload.TryGetValue("connect", out var connect) && scenario.UsesProxy ? connect.ProxyCpuMillisecondsPerOperation : double.NaN, "0.0")} |");
			}
			report.AppendLine();
		}

		private static void AppendScalability(StringBuilder report, IReadOnlyList<BenchmarkResult> results)
		{
			if (!results.Any(result => result.Concurrency > 1))
				return;

			report.AppendLine("### Concurrent-client scalability");
			report.AppendLine();
			report.AppendLine("Each row lets the listed number of clients run the workload at the same time. Aggregate throughput is the median of the measured iteration windows, so the one-client rows are comparable with the tables above. Scaling is relative to the same scenario's one-client result and efficiency is scaling divided by the client count. Proxy CPU is shown per unit of work and as consumed cores, where 1.0 means one full core was busy on average over the whole measured window.");
			report.AppendLine();

			AppendDownloadScalabilityTable(report, results, "stream", "Download");
			AppendDownloadScalabilityTable(report, results, "upload", "Upload");
			AppendPingScalabilityTable(report, results);
			AppendConnectScalabilityTable(report, results);
		}

		private static void AppendDownloadScalabilityTable(StringBuilder report, IReadOnlyList<BenchmarkResult> results,
		                                                   string workload, string title)
		{
			var data = results.Where(result => result.Workload == workload).ToArray();
			if (!data.Any(result => result.Concurrency > 1))
				return;

			report.AppendLine($"#### {title} scalability");
			report.AppendLine();
			report.AppendLine("| Scenario | Clients | Aggregate MiB/s | Per client (MiB/s) | Scaling | Efficiency | Proxy CPU (ms/MiB) | Proxy CPU (cores) | Client CPU (cores) |");
			report.AppendLine("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
			foreach (var scenario in data.Select(result => result.Scenario).Distinct())
			{
				var baseline = data.FirstOrDefault(result => result.Scenario.Id == scenario.Id && result.Concurrency == 1);
				foreach (var result in data.Where(result => result.Scenario.Id == scenario.Id).OrderBy(result => result.Concurrency))
				{
					var scaling = baseline == null
						? double.NaN
						: result.AggregateMegabytesPerSecond / baseline.AggregateMegabytesPerSecond;
					report.AppendLine(
						$"| {scenario.Id} | {result.Concurrency} | " +
						$"{Format(result.AggregateMegabytesPerSecond, "0.0")} | " +
						$"{Format(result.PerClientMegabytesPerSecond, "0.0")} | " +
						$"{FormatRatio(scaling)} | " +
						$"{FormatEfficiency(scaling, result.Concurrency)} | " +
						$"{Format(scenario.UsesProxy ? result.ProxyCpuMsPerMegabyte : double.NaN, "0.00")} | " +
						$"{Format(scenario.UsesProxy ? result.ProxyCpuCores : double.NaN, "0.00")} | " +
						$"{Format(result.ClientCpuCores, "0.00")} |");
				}
			}
			report.AppendLine();
		}

		private static void AppendPingScalabilityTable(StringBuilder report, IReadOnlyList<BenchmarkResult> results)
		{
			var data = results.Where(result => result.Workload == "ping").ToArray();
			if (!data.Any(result => result.Concurrency > 1))
				return;

			report.AppendLine("#### Ping scalability");
			report.AppendLine();
			report.AppendLine("| Scenario | Clients | Queries/s | Scaling | Efficiency | p50 (us) | p95 (us) | Proxy CPU (us/query) | Proxy CPU (cores) | Client CPU (cores) |");
			report.AppendLine("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
			foreach (var scenario in data.Select(result => result.Scenario).Distinct())
			{
				var baseline = data.FirstOrDefault(result => result.Scenario.Id == scenario.Id && result.Concurrency == 1);
				foreach (var result in data.Where(result => result.Scenario.Id == scenario.Id).OrderBy(result => result.Concurrency))
				{
					var scaling = baseline == null
						? double.NaN
						: result.AggregateOperationsPerSecond / baseline.AggregateOperationsPerSecond;
					report.AppendLine(
						$"| {scenario.Id} | {result.Concurrency} | " +
						$"{Format(result.AggregateOperationsPerSecond, "0")} | " +
						$"{FormatRatio(scaling)} | " +
						$"{FormatEfficiency(scaling, result.Concurrency)} | " +
						$"{Format(result.MedianLatencyMicroseconds, "0.0")} | " +
						$"{Format(result.P95LatencyMicroseconds, "0.0")} | " +
						$"{Format(scenario.UsesProxy ? result.ProxyCpuMicrosecondsPerOperation : double.NaN, "0.0")} | " +
						$"{Format(scenario.UsesProxy ? result.ProxyCpuCores : double.NaN, "0.00")} | " +
						$"{Format(result.ClientCpuCores, "0.00")} |");
				}
			}
			report.AppendLine();
		}

		private static void AppendConnectScalabilityTable(StringBuilder report, IReadOnlyList<BenchmarkResult> results)
		{
			var data = results.Where(result => result.Workload == "connect").ToArray();
			if (!data.Any(result => result.Concurrency > 1))
				return;

			report.AppendLine("#### Connection setup scalability");
			report.AppendLine();
			report.AppendLine("| Scenario | Clients | Connections/s | Scaling | Efficiency | Proxy CPU (ms/connect) | Proxy CPU (cores) | Client CPU (cores) |");
			report.AppendLine("|---|---:|---:|---:|---:|---:|---:|---:|");
			foreach (var scenario in data.Select(result => result.Scenario).Distinct())
			{
				var baseline = data.FirstOrDefault(result => result.Scenario.Id == scenario.Id && result.Concurrency == 1);
				foreach (var result in data.Where(result => result.Scenario.Id == scenario.Id).OrderBy(result => result.Concurrency))
				{
					var scaling = baseline == null
						? double.NaN
						: result.AggregateOperationsPerSecond / baseline.AggregateOperationsPerSecond;
					report.AppendLine(
						$"| {scenario.Id} | {result.Concurrency} | " +
						$"{Format(result.AggregateOperationsPerSecond, "0.0")} | " +
						$"{FormatRatio(scaling)} | " +
						$"{FormatEfficiency(scaling, result.Concurrency)} | " +
						$"{Format(scenario.UsesProxy ? result.ProxyCpuMillisecondsPerOperation : double.NaN, "0.0")} | " +
						$"{Format(scenario.UsesProxy ? result.ProxyCpuCores : double.NaN, "0.00")} | " +
						$"{Format(result.ClientCpuCores, "0.00")} |");
				}
			}
			report.AppendLine();
		}

		private static void AppendComparisons(StringBuilder report, IReadOnlyList<BenchmarkResult> results)
		{
			report.AppendLine("### Comparisons");
			report.AppendLine();
			AppendComparison(report, results, "plaintext", "tds7-client");
			AppendComparison(report, results, "plaintext", "strict-client");
			AppendComparison(report, results, "plaintext", "tds7-server");
			AppendComparison(report, results, "plaintext", "strict-server");
			AppendComparison(report, results, "plaintext", "tds7-both");
			AppendComparison(report, results, "plaintext", "strict-both");
			AppendComparison(report, results, "tds7-both", "strict-both");
			AppendComparison(report, results, "direct-plaintext", "plaintext");
			AppendComparison(report, results, "direct-strict", "strict-both");
			report.AppendLine();
		}

		private static void AppendComparison(StringBuilder report, IReadOnlyList<BenchmarkResult> results,
		                                     string baselineId, string candidateId)
		{
			var baseline = results.Where(result => result.Scenario.Id == baselineId && result.Concurrency == 1).ToDictionary(result => result.Workload);
			var candidate = results.Where(result => result.Scenario.Id == candidateId && result.Concurrency == 1).ToDictionary(result => result.Workload);
			if (baseline.Count == 0 || candidate.Count == 0)
				return;

			var parts = new List<string>();
			if (baseline.TryGetValue("stream", out var baselineStream) && candidate.TryGetValue("stream", out var candidateStream))
				parts.Add($"download {PercentChange(baselineStream.MedianThroughputMegabytesPerSecond, candidateStream.MedianThroughputMegabytesPerSecond)}");
			if (baseline.TryGetValue("upload", out var baselineUpload) && candidate.TryGetValue("upload", out var candidateUpload))
				parts.Add($"upload {PercentChange(baselineUpload.MedianThroughputMegabytesPerSecond, candidateUpload.MedianThroughputMegabytesPerSecond)}");
			if (baseline.TryGetValue("ping", out var baselinePing) && candidate.TryGetValue("ping", out var candidatePing))
				parts.Add($"ping p50 {PercentChange(baselinePing.MedianMicrosecondsPerOperation, candidatePing.MedianMicrosecondsPerOperation)}");
			if (baseline.TryGetValue("connect", out var baselineConnect) && candidate.TryGetValue("connect", out var candidateConnect))
				parts.Add($"connect {PercentChange(baselineConnect.MedianMillisecondsPerOperation, candidateConnect.MedianMillisecondsPerOperation)}");

			var cpu = string.Empty;
			if (baseline.TryGetValue("stream", out var baselineCpuStream) && candidate.TryGetValue("stream", out var candidateCpuStream) &&
			    !double.IsNaN(baselineCpuStream.ProxyCpuMsPerMegabyte) && !double.IsNaN(candidateCpuStream.ProxyCpuMsPerMegabyte))
				cpu = $" Proxy CPU on download: {Format(baselineCpuStream.ProxyCpuMsPerMegabyte, "0.00")} -> {Format(candidateCpuStream.ProxyCpuMsPerMegabyte, "0.00")} ms/MiB ({PercentChange(baselineCpuStream.ProxyCpuMsPerMegabyte, candidateCpuStream.ProxyCpuMsPerMegabyte)}).";

			if (parts.Count > 0)
				report.AppendLine($"- **{baselineId} -> {candidateId}**: {string.Join(", ", parts)}.{cpu}");
		}

		private static string PercentChange(double baseline, double value)
		{
			if (double.IsNaN(baseline) || double.IsNaN(value) || baseline == 0)
				return "n/a";
			return ((value / baseline - 1.0) * 100.0).ToString("+0.0;-0.0;0.0", CultureInfo.InvariantCulture) + "%";
		}

		private static string Format(double value, string format) =>
			double.IsNaN(value) ? "-" : value.ToString(format, CultureInfo.InvariantCulture);

		private static string FormatRatio(double value) =>
			double.IsNaN(value) ? "-" : value.ToString("0.00", CultureInfo.InvariantCulture) + "x";

		private static string FormatEfficiency(double scaling, int clients) =>
			double.IsNaN(scaling) || clients <= 0
				? "-"
				: (scaling / clients * 100.0).ToString("0", CultureInfo.InvariantCulture) + "%";

		private static string FormatBytes(long bytes) =>
			bytes >= 1024 * 1024 ? $"{bytes / (1024.0 * 1024.0):0.#} MiB" : $"{bytes / 1024.0:0.#} KiB";

		private static byte[] CreateMsSqlConf() =>
			Encoding.ASCII.GetBytes(
				"[network]\n" +
				"forceencryption = 0\n" +
				"tlscert = /var/opt/mssql/certs/server.crt\n" +
				"tlskey = /var/opt/mssql/certs/server.key\n");

		private static byte[] CreateCertificatePem(X509Certificate2 certificate) =>
			Encoding.ASCII.GetBytes(new string(PemEncoding.Write("CERTIFICATE", certificate.RawData)) + "\n");

		private static byte[] CreatePrivateKeyPem(X509Certificate2 certificate)
		{
			using var key = certificate.GetRSAPrivateKey();
			return Encoding.ASCII.GetBytes(new string(PemEncoding.WriteString("PRIVATE KEY", key.ExportPkcs8PrivateKey())) + "\n");
		}

		private static void TryDelete(string path)
		{
			try
			{
				File.Delete(path);
			}
			catch (Exception)
			{
				// Best effort cleanup only.
			}
		}
	}
}
