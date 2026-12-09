using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// Command-line options shared by the benchmark host, the proxy process and the benchmark client.
	/// The host starts the SQL Server container and the proxy process, then starts one client process per
	/// measured workload; the proxy process reports its own CPU time to the host.
	/// </summary>
	internal sealed class BenchmarkOptions
	{
		public const int WarmupConnections = 10;
		public const int WarmupSequentialConnections = 60;
		public const int WarmupConcurrentConnections = 80;
		public const string Usage =
			"TDSProxy TLS benchmark\n" +
			"\n" +
			"Host usage (default):\n" +
			"  dotnet run -c Release --project src/TDSProxyBenchmarks -- [options]\n" +
			"    --iterations N      measured iterations per workload (default 5)\n" +
			"    --warmups N         warmup iterations on the same connection (default 1)\n" +
			"    --rounds N          fresh-connection rounds per workload (default 3)\n" +
			"    --round-summary S   best or median round to report for each workload/level (default best)\n" +
			"    --payload-rows N    rows in the download table (default 32)\n" +
			"    --payload-bytes N   bytes per download row (default 1048576)\n" +
			"    --upload-bytes N    bytes per upload query (default 16777216)\n" +
			"    --pings N           round trips per latency iteration, per client (default 500)\n" +
			"    --connections N     connections per connect iteration, per client (default 20)\n" +
			"    --concurrency LIST  client connections per workload; comma-separated levels sweep each level (default 1)\n" +
			"    --packet-size N     TDS packet size requested by the client; 0 = driver default (default 0)\n" +
			"    --workloads LIST    stream,upload,ping,connect (default all)\n" +
			"    --scenarios LIST    scenario ids (default all)\n" +
			"    --no-direct         skip the direct-to-SQL-Server baselines\n" +
			"    --output PATH       also write the Markdown report to PATH\n" +
			"    --quick             small dataset and fewer iterations for a smoke run\n" +
			"\n" +
			"Client usage (started by the host):\n" +
			"  --client --port N --encrypt none|mandatory|strict --workload W --concurrency N ...\n";

		public bool ShowHelp { get; private set; }
		public bool Client { get; private set; }
		public bool Serve { get; private set; }
		public string CertificatePath { get; private set; }
		public string CertificatePassword { get; private set; }
		public int SqlPort { get; private set; }
		public bool IncludeDirect { get; private set; } = true;
		public string Workload { get; private set; } = "stream";
		public int Port { get; private set; }
		public string DataSource { get; internal set; }
		public ClientEncryptionMode Encrypt { get; private set; } = ClientEncryptionMode.None;
		public string ServerCertificate { get; internal set; }
		public string Database { get; private set; } = "master";
		public string User { get; internal set; }
		public string Password { get; internal set; }
		public int Warmups { get; private set; } = 1;
		public int Iterations { get; private set; } = 5;
		public int Rounds { get; private set; } = 3;
		public string RoundSummary { get; private set; } = "best";
		public int PayloadRows { get; private set; } = 32;
		public int PayloadBytes { get; private set; } = 1024 * 1024;
		public int UploadBytes { get; private set; } = 16 * 1024 * 1024;
		public int Pings { get; private set; } = 500;
		public int Connections { get; private set; } = 20;
		public IReadOnlyList<int> ConcurrencyLevels { get; private set; } = new[] {1};
		public int Concurrency => ConcurrencyLevels.Count == 0 ? 1 : ConcurrencyLevels[0];
		public int PacketSize { get; private set; }
		public IReadOnlyList<string> Scenarios { get; private set; }
		public IReadOnlyList<string> Workloads { get; private set; }
		public string OutputPath { get; private set; }

		/// <summary>
		/// A copy with a short connection-setup warmup. The host runs it sequentially first, then at the
		/// highest concurrency level, so the proxy is JITted and its thread pool has seen concurrent
		/// handshakes before measured traffic starts.
		/// </summary>
		public BenchmarkOptions CreateWarmupOptions(int concurrency, int totalConnections)
		{
			var warmup = (BenchmarkOptions)MemberwiseClone();
			warmup.ConcurrencyLevels = new[] {Math.Max(1, concurrency)};
			warmup.Connections = WarmupConnections;
			warmup.Warmups = 0;
			warmup.Iterations = Math.Max(1,
				(int)Math.Ceiling(totalConnections / (double)(warmup.Concurrency * WarmupConnections)));
			return warmup;
		}

		public static BenchmarkOptions Parse(string[] args)
		{
			var options = new BenchmarkOptions();

			for (var index = 0; index < args.Length; index++)
			{
				switch (args[index])
				{
					case "--help":
					case "-h":
						options.ShowHelp = true;
						break;
					case "--client":
						options.Client = true;
						break;
					case "--serve":
						options.Serve = true;
						break;
					case "--cert":
						options.CertificatePath = NextValue(args, ref index);
						break;
					case "--cert-password":
						options.CertificatePassword = NextValue(args, ref index);
						break;
					case "--sql-port":
						options.SqlPort = ParseInt(NextValue(args, ref index), arg: "--sql-port");
						break;
					case "--quick":
						options.Warmups = 1;
						options.Iterations = 3;
						options.Rounds = 1;
						options.PayloadRows = 8;
						options.PayloadBytes = 256 * 1024;
						options.UploadBytes = 4 * 1024 * 1024;
						options.Pings = 200;
						options.Connections = 10;
						break;
					case "--no-direct":
						options.IncludeDirect = false;
						break;
					case "--workload":
						options.Workload = NextValue(args, ref index);
						break;
					case "--workloads":
						options.Workloads = SplitList(NextValue(args, ref index))
							.Distinct(StringComparer.OrdinalIgnoreCase)
							.ToArray();
						break;
					case "--scenarios":
						options.Scenarios = SplitList(NextValue(args, ref index));
						break;
					case "--port":
						options.Port = ParseInt(NextValue(args, ref index), arg: "--port");
						break;
					case "--data-source":
						options.DataSource = NextValue(args, ref index);
						break;
					case "--encrypt":
						options.Encrypt = ParseEncryption(NextValue(args, ref index));
						break;
					case "--server-cert":
						options.ServerCertificate = NextValue(args, ref index);
						break;
					case "--database":
						options.Database = NextValue(args, ref index);
						break;
					case "--user":
						options.User = NextValue(args, ref index);
						break;
					case "--password":
						options.Password = NextValue(args, ref index);
						break;
					case "--warmups":
						options.Warmups = ParseInt(NextValue(args, ref index), arg: "--warmups");
						break;
					case "--iterations":
						options.Iterations = ParseInt(NextValue(args, ref index), arg: "--iterations");
						break;
					case "--rounds":
						options.Rounds = ParseInt(NextValue(args, ref index), arg: "--rounds");
						break;
					case "--round-summary":
						options.RoundSummary = NextValue(args, ref index).ToLowerInvariant();
						break;
					case "--payload-rows":
						options.PayloadRows = ParseInt(NextValue(args, ref index), arg: "--payload-rows");
						break;
					case "--payload-bytes":
						options.PayloadBytes = ParseInt(NextValue(args, ref index), arg: "--payload-bytes");
						break;
					case "--upload-bytes":
						options.UploadBytes = ParseInt(NextValue(args, ref index), arg: "--upload-bytes");
						break;
					case "--pings":
						options.Pings = ParseInt(NextValue(args, ref index), arg: "--pings");
						break;
					case "--connections":
						options.Connections = ParseInt(NextValue(args, ref index), arg: "--connections");
						break;
					case "--concurrency":
						options.ConcurrencyLevels = ParseConcurrency(NextValue(args, ref index));
						break;
					case "--packet-size":
						options.PacketSize = ParseInt(NextValue(args, ref index), arg: "--packet-size");
						break;
					case "--output":
						options.OutputPath = NextValue(args, ref index);
						break;
					default:
						throw new ArgumentException($"Unknown argument '{args[index]}'.\n\n{Usage}");
				}
			}

			if (options.ShowHelp)
				return options;

			if (options.RoundSummary != "best" && options.RoundSummary != "median")
				throw new ArgumentException("--round-summary must be 'best' or 'median'.");

			if (options.Serve)
			{
				if (string.IsNullOrEmpty(options.CertificatePath))
					throw new ArgumentException("The proxy server needs --cert.");
				if (options.SqlPort <= 0)
					throw new ArgumentException("The proxy server needs --sql-port.");
				if (options.Scenarios == null || options.Scenarios.Count == 0)
					throw new ArgumentException("The proxy server needs --scenarios.");
			}
			else if (options.Client)
			{
				if (options.Port <= 0 && string.IsNullOrEmpty(options.DataSource))
					throw new ArgumentException("The client needs --port or --data-source.");
				if (string.IsNullOrEmpty(options.User) || options.Password == null)
					throw new ArgumentException("The client needs --user and --password.");
				if (options.ConcurrencyLevels.Count != 1)
					throw new ArgumentException("A client process needs exactly one --concurrency value; the host sweeps the list.");
			}
			else
			{
				options.Scenarios ??= BenchmarkScenario.All.Select(scenario => scenario.Id).ToArray();
				options.Workloads ??= new[] {"stream", "upload", "ping", "connect"};
				if (!options.IncludeDirect)
					options.Scenarios = options.Scenarios.Where(id => !id.StartsWith("direct-", StringComparison.OrdinalIgnoreCase)).ToArray();
			}

			return options;
		}

		private static string NextValue(string[] args, ref int index)
		{
			if (index + 1 >= args.Length)
				throw new ArgumentException($"Missing value for '{args[index]}'.\n\n{Usage}");
			return args[++index];
		}

		private static int ParseInt(string value, string arg) =>
			int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var result) && result >= 0
				? result
				: throw new ArgumentException($"'{value}' is not a valid non-negative integer for {arg}.");

		private static IReadOnlyList<int> ParseConcurrency(string value)
		{
			var levels = new List<int>();
			foreach (var part in SplitList(value))
			{
				if (!int.TryParse(part, NumberStyles.Integer, CultureInfo.InvariantCulture, out var level) || level <= 0)
					throw new ArgumentException($"'{part}' is not a valid positive concurrency level.");
				if (!levels.Contains(level))
					levels.Add(level);
			}

			if (levels.Count == 0)
				throw new ArgumentException("--concurrency needs at least one positive level.");
			levels.Sort();
			return levels;
		}

		private static ClientEncryptionMode ParseEncryption(string value)
		{
			if (Enum.TryParse<ClientEncryptionMode>(value, true, out var mode))
				return mode;
			throw new ArgumentException($"Unknown encryption mode '{value}'; expected none, mandatory or strict.");
		}

		private static IReadOnlyList<string> SplitList(string value) =>
			value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
	}
}
