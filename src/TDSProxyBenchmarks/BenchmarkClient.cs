using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Data.SqlClient;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// The client half of the benchmark. Each workload is an independent process so its managed heap,
	/// thread pool and connection are not polluted by the previous scenario. The client reports its own
	/// CPU time only as a diagnostic; the authoritative proxy cost is measured by the host process.
	/// </summary>
	internal static class BenchmarkClient
	{
		private const string DownloadQuery = "SELECT payload FROM dbo.tdsproxy_bench_payload ORDER BY id";
		private const string UploadQuery = "SELECT DATALENGTH(@payload)";
		private const string PingQuery = "SELECT 1";

		public static async Task<int> RunAsync(BenchmarkOptions options)
		{
			var connectionString = BuildConnectionString(options);
			switch (options.Workload)
			{
				case "stream":
					await RunStreamAsync(connectionString, options).ConfigureAwait(false);
					break;
				case "upload":
					await RunUploadAsync(connectionString, options).ConfigureAwait(false);
					break;
				case "ping":
					await RunPingAsync(connectionString, options).ConfigureAwait(false);
					break;
				case "connect":
					await RunConnectAsync(connectionString, options).ConfigureAwait(false);
					break;
				case "idle":
					await RunIdleAsync(connectionString).ConfigureAwait(false);
					break;
				default:
					throw new ArgumentException($"Unknown workload '{options.Workload}'; expected stream, upload, ping or connect.");
			}

			return 0;
		}

		private static string BuildConnectionString(BenchmarkOptions options)
		{
			var builder = new SqlConnectionStringBuilder
			{
				DataSource = options.DataSource ?? $"127.0.0.1,{options.Port}",
				UserID = options.User,
				Password = options.Password,
				InitialCatalog = options.Database,
				Encrypt = options.Encrypt switch
				{
					ClientEncryptionMode.None => SqlConnectionEncryptOption.Optional,
					ClientEncryptionMode.Mandatory => SqlConnectionEncryptOption.Mandatory,
					ClientEncryptionMode.Strict => SqlConnectionEncryptOption.Strict,
					_ => throw new ArgumentOutOfRangeException(nameof(options.Encrypt))
				},
				Pooling = false,
				ConnectTimeout = 60,
				ApplicationName = "TDSProxyBenchmarks"
			};
			if (options.PacketSize > 0)
				builder.PacketSize = options.PacketSize;
			if (!string.IsNullOrEmpty(options.ServerCertificate))
				builder.ServerCertificate = options.ServerCertificate;
			return builder.ConnectionString;
		}

		private static async Task RunStreamAsync(string connectionString, BenchmarkOptions options)
		{
			await using var connection = new SqlConnection(connectionString);
			await connection.OpenAsync().ConfigureAwait(false);
			using var command = new SqlCommand(DownloadQuery, connection) {CommandTimeout = 0};

			for (var i = 0; i < options.Warmups; i++)
				await ReadPayloadAsync(command).ConfigureAwait(false);
			Ready();

			var elapsed = new double[options.Iterations];
			var clientCpu = new double[options.Iterations];
			long bytes = 0;
			for (var i = 0; i < options.Iterations; i++)
			{
				CollectGarbage();
				var cpuBefore = Process.GetCurrentProcess().TotalProcessorTime;
				var stopwatch = Stopwatch.StartNew();
				bytes += await ReadPayloadAsync(command).ConfigureAwait(false);
				stopwatch.Stop();
				clientCpu[i] = (Process.GetCurrentProcess().TotalProcessorTime - cpuBefore).TotalMilliseconds;
				elapsed[i] = stopwatch.Elapsed.TotalMilliseconds;
			}

			WriteResult(new
			{
				elapsedMs = elapsed,
				clientCpuMs = clientCpu,
				bytes,
				operations = options.Iterations
			});
		}

		private static async Task<long> ReadPayloadAsync(SqlCommand command)
		{
			await using var reader = await command.ExecuteReaderAsync(CommandBehavior.SequentialAccess).ConfigureAwait(false);
			var buffer = new byte[64 * 1024];
			long bytes = 0;
			while (await reader.ReadAsync().ConfigureAwait(false))
			{
				long offset = 0;
				int read;
				while ((read = (int)reader.GetBytes(0, offset, buffer, 0, buffer.Length)) > 0)
				{
					bytes += read;
					offset += read;
				}
			}

			return bytes;
		}

		private static async Task RunUploadAsync(string connectionString, BenchmarkOptions options)
		{
			var payload = new byte[options.UploadBytes];
			new Random(20261208).NextBytes(payload);

			await using var connection = new SqlConnection(connectionString);
			await connection.OpenAsync().ConfigureAwait(false);
			using var command = new SqlCommand(UploadQuery, connection) {CommandTimeout = 0};
			var parameter = command.Parameters.Add("@payload", SqlDbType.VarBinary, -1);
			parameter.Value = payload;

			for (var i = 0; i < options.Warmups; i++)
				await command.ExecuteScalarAsync().ConfigureAwait(false);
			Ready();

			var elapsed = new double[options.Iterations];
			var clientCpu = new double[options.Iterations];
			for (var i = 0; i < options.Iterations; i++)
			{
				CollectGarbage();
				var cpuBefore = Process.GetCurrentProcess().TotalProcessorTime;
				var stopwatch = Stopwatch.StartNew();
				await command.ExecuteScalarAsync().ConfigureAwait(false);
				stopwatch.Stop();
				clientCpu[i] = (Process.GetCurrentProcess().TotalProcessorTime - cpuBefore).TotalMilliseconds;
				elapsed[i] = stopwatch.Elapsed.TotalMilliseconds;
			}

			WriteResult(new
			{
				elapsedMs = elapsed,
				clientCpuMs = clientCpu,
				bytes = (long)payload.Length * options.Iterations,
				operations = options.Iterations
			});
		}

		private static async Task RunPingAsync(string connectionString, BenchmarkOptions options)
		{
			await using var connection = new SqlConnection(connectionString);
			await connection.OpenAsync().ConfigureAwait(false);
			using var command = new SqlCommand(PingQuery, connection) {CommandTimeout = 0};

			for (var i = 0; i < options.Warmups; i++)
				await command.ExecuteScalarAsync().ConfigureAwait(false);
			Ready();

			var elapsed = new double[options.Iterations];
			var clientCpu = new double[options.Iterations];
			var latencyMicros = new List<double>(options.Iterations * options.Pings);
			for (var i = 0; i < options.Iterations; i++)
			{
				CollectGarbage();
				var cpuBefore = Process.GetCurrentProcess().TotalProcessorTime;
				var iteration = Stopwatch.StartNew();
				for (var ping = 0; ping < options.Pings; ping++)
				{
					var roundTrip = Stopwatch.StartNew();
					await command.ExecuteScalarAsync().ConfigureAwait(false);
					roundTrip.Stop();
					latencyMicros.Add(roundTrip.Elapsed.TotalMilliseconds * 1000.0);
				}

				iteration.Stop();
				clientCpu[i] = (Process.GetCurrentProcess().TotalProcessorTime - cpuBefore).TotalMilliseconds;
				elapsed[i] = iteration.Elapsed.TotalMilliseconds;
			}

			WriteResult(new
			{
				elapsedMs = elapsed,
				clientCpuMs = clientCpu,
				bytes = 0L,
				operations = (long)options.Iterations * options.Pings,
				latencyMicros = latencyMicros.ToArray()
			});
		}

		private static async Task RunConnectAsync(string connectionString, BenchmarkOptions options)
		{
			for (var i = 0; i < options.Warmups; i++)
				await OpenAndPingAsync(connectionString).ConfigureAwait(false);
			// Make sure the listener has accepted at least one connection before the measured window.
			await OpenAndPingAsync(connectionString).ConfigureAwait(false);
			Ready();

			var elapsed = new double[options.Iterations];
			var clientCpu = new double[options.Iterations];
			for (var i = 0; i < options.Iterations; i++)
			{
				CollectGarbage();
				var cpuBefore = Process.GetCurrentProcess().TotalProcessorTime;
				var stopwatch = Stopwatch.StartNew();
				for (var connection = 0; connection < options.Connections; connection++)
					await OpenAndPingAsync(connectionString).ConfigureAwait(false);
				stopwatch.Stop();
				clientCpu[i] = (Process.GetCurrentProcess().TotalProcessorTime - cpuBefore).TotalMilliseconds;
				elapsed[i] = stopwatch.Elapsed.TotalMilliseconds;
			}

			WriteResult(new
			{
				elapsedMs = elapsed,
				clientCpuMs = clientCpu,
				bytes = 0L,
				operations = (long)options.Iterations * options.Connections
			});
		}

		private static async Task RunIdleAsync(string connectionString)
		{
			await using var connection = new SqlConnection(connectionString);
			await connection.OpenAsync().ConfigureAwait(false);
			Ready();

			var stopwatch = Stopwatch.StartNew();
			await Task.Delay(1000).ConfigureAwait(false);
			stopwatch.Stop();
			WriteResult(new
			{
				elapsedMs = new[] {stopwatch.Elapsed.TotalMilliseconds},
				clientCpuMs = new[] {0.0},
				bytes = 0L,
				operations = 1L
			});
		}

		private static async Task OpenAndPingAsync(string connectionString)
		{
			await using var connection = new SqlConnection(connectionString);
			await connection.OpenAsync().ConfigureAwait(false);
			using var command = new SqlCommand(PingQuery, connection) {CommandTimeout = 0};
			await command.ExecuteScalarAsync().ConfigureAwait(false);
		}

		private static void Ready()
		{
			Console.Out.WriteLine("READY");
			Console.Out.Flush();
			if (Console.In.ReadLine() == null)
				throw new OperationCanceledException("The benchmark host closed the client input before starting the measurement.");
		}

		private static void WriteResult(object result)
		{
			Console.Out.WriteLine(JsonSerializer.Serialize(result));
			Console.Out.Flush();
		}

		private static void CollectGarbage()
		{
			GC.Collect();
			GC.WaitForPendingFinalizers();
			GC.Collect();
		}
	}
}
