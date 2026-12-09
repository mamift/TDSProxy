using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Data.SqlClient;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// The client half of the benchmark. Each workload is an independent process so its managed heap,
	/// thread pool and connections are not polluted by the previous scenario. A workload runs one or
	/// more concurrent workers, each with its own connection; their aggregate result is reported to the
	/// host. The client reports its own CPU time only as a diagnostic; the authoritative proxy cost is
	/// measured by the host process.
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
					await RunConcurrentAsync(options, () => StreamSession.CreateAsync(connectionString)).ConfigureAwait(false);
					break;
				case "upload":
					await RunUploadAsync(connectionString, options).ConfigureAwait(false);
					break;
				case "ping":
					await RunConcurrentAsync(options, () => PingSession.CreateAsync(connectionString, options.Pings)).ConfigureAwait(false);
					break;
				case "connect":
					await RunConcurrentAsync(options, () => Task.FromResult(new ConnectSession(connectionString, options.Connections))).ConfigureAwait(false);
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

		private static async Task RunUploadAsync(string connectionString, BenchmarkOptions options)
		{
			var payload = new byte[options.UploadBytes];
			new Random(20261208).NextBytes(payload);
			await RunConcurrentAsync(options, () => UploadSession.CreateAsync(connectionString, payload)).ConfigureAwait(false);
		}

		/// <summary>
		/// Runs <see cref="BenchmarkOptions.Concurrency"/> workers in parallel, each with its own
		/// session and connection. Every measured iteration is gated so all workers start together;
		/// the aggregate bytes, operations, CPU and latency samples are reported to the host.
		/// </summary>
		private static async Task RunConcurrentAsync<TSession>(BenchmarkOptions options, Func<Task<TSession>> createSession)
			where TSession : WorkloadSession
		{
			var concurrency = Math.Max(1, options.Concurrency);
			var sessions = new TSession[concurrency];
			try
			{
				for (var index = 0; index < concurrency; index++)
					sessions[index] = await createSession().ConfigureAwait(false);

				await Task.WhenAll(sessions.Select(session => session.WarmupAsync(options.Warmups))).ConfigureAwait(false);
				Ready();

				var elapsed = new double[options.Iterations];
				var clientCpu = new double[options.Iterations];
				var latencyMicros = new List<double>();
				long bytes = 0;
				long operations = 0;
				var wall = Stopwatch.StartNew();
				for (var iteration = 0; iteration < options.Iterations; iteration++)
				{
					CollectGarbage();
					var cpuBefore = Process.GetCurrentProcess().TotalProcessorTime;
					var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
					var workers = new Task<WorkloadIteration>[concurrency];
					for (var worker = 0; worker < concurrency; worker++)
					{
						var session = sessions[worker];
						workers[worker] = Task.Run(async () =>
						{
							await gate.Task.ConfigureAwait(false);
							return await session.RunIterationAsync().ConfigureAwait(false);
						});
					}

					var stopwatch = Stopwatch.StartNew();
					gate.SetResult(true);
					var iterations = await Task.WhenAll(workers).ConfigureAwait(false);
					stopwatch.Stop();
					clientCpu[iteration] = (Process.GetCurrentProcess().TotalProcessorTime - cpuBefore).TotalMilliseconds;
					elapsed[iteration] = stopwatch.Elapsed.TotalMilliseconds;
					foreach (var result in iterations)
					{
						bytes += result.Bytes;
						operations += result.Operations;
						if (result.LatencyMicros.Length > 0)
							latencyMicros.AddRange(result.LatencyMicros);
					}
				}
				wall.Stop();

				WriteResult(new
				{
					concurrency,
					wallMs = wall.Elapsed.TotalMilliseconds,
					elapsedMs = elapsed,
					clientCpuMs = clientCpu,
					bytes,
					operations,
					latencyMicros = latencyMicros.ToArray()
				});
			}
			finally
			{
				foreach (var session in sessions)
				{
					if (session != null)
						await session.DisposeAsync().ConfigureAwait(false);
				}
			}
		}

		private abstract class WorkloadSession : IAsyncDisposable
		{
			public abstract Task WarmupAsync(int iterations);
			public abstract Task<WorkloadIteration> RunIterationAsync();
			public abstract ValueTask DisposeAsync();
		}

		private sealed class StreamSession : WorkloadSession
		{
			private readonly SqlConnection _connection;
			private readonly SqlCommand _command;

			private StreamSession(SqlConnection connection, SqlCommand command)
			{
				_connection = connection;
				_command = command;
			}

			public static async Task<StreamSession> CreateAsync(string connectionString)
			{
				var connection = new SqlConnection(connectionString);
				await connection.OpenAsync().ConfigureAwait(false);
				return new StreamSession(connection, new SqlCommand(DownloadQuery, connection) {CommandTimeout = 0});
			}

			public override async Task WarmupAsync(int iterations)
			{
				for (var i = 0; i < iterations; i++)
					await ReadPayloadAsync(_command).ConfigureAwait(false);
			}

			public override async Task<WorkloadIteration> RunIterationAsync() =>
				new WorkloadIteration(bytes: await ReadPayloadAsync(_command).ConfigureAwait(false), operations: 1);

			public override async ValueTask DisposeAsync()
			{
				_command.Dispose();
				await _connection.DisposeAsync().ConfigureAwait(false);
			}
		}

		private sealed class UploadSession : WorkloadSession
		{
			private readonly SqlConnection _connection;
			private readonly SqlCommand _command;
			private readonly long _bytesPerIteration;

			private UploadSession(SqlConnection connection, SqlCommand command, long bytesPerIteration)
			{
				_connection = connection;
				_command = command;
				_bytesPerIteration = bytesPerIteration;
			}

			public static async Task<UploadSession> CreateAsync(string connectionString, byte[] payload)
			{
				var connection = new SqlConnection(connectionString);
				await connection.OpenAsync().ConfigureAwait(false);
				var command = new SqlCommand(UploadQuery, connection) {CommandTimeout = 0};
				command.Parameters.Add("@payload", SqlDbType.VarBinary, -1).Value = payload;
				return new UploadSession(connection, command, payload.Length);
			}

			public override async Task WarmupAsync(int iterations)
			{
				for (var i = 0; i < iterations; i++)
					await _command.ExecuteScalarAsync().ConfigureAwait(false);
			}

			public override async Task<WorkloadIteration> RunIterationAsync()
			{
				await _command.ExecuteScalarAsync().ConfigureAwait(false);
				return new WorkloadIteration(bytes: _bytesPerIteration, operations: 1);
			}

			public override async ValueTask DisposeAsync()
			{
				_command.Dispose();
				await _connection.DisposeAsync().ConfigureAwait(false);
			}
		}

		private sealed class PingSession : WorkloadSession
		{
			private readonly SqlConnection _connection;
			private readonly SqlCommand _command;
			private readonly int _pings;

			private PingSession(SqlConnection connection, SqlCommand command, int pings)
			{
				_connection = connection;
				_command = command;
				_pings = pings;
			}

			public static async Task<PingSession> CreateAsync(string connectionString, int pings)
			{
				var connection = new SqlConnection(connectionString);
				await connection.OpenAsync().ConfigureAwait(false);
				return new PingSession(connection, new SqlCommand(PingQuery, connection) {CommandTimeout = 0}, pings);
			}

			public override async Task WarmupAsync(int iterations)
			{
				for (var i = 0; i < iterations; i++)
					await _command.ExecuteScalarAsync().ConfigureAwait(false);
			}

			public override async Task<WorkloadIteration> RunIterationAsync()
			{
				var latencyMicros = new double[_pings];
				for (var ping = 0; ping < _pings; ping++)
				{
					var roundTrip = Stopwatch.StartNew();
					await _command.ExecuteScalarAsync().ConfigureAwait(false);
					roundTrip.Stop();
					latencyMicros[ping] = roundTrip.Elapsed.TotalMilliseconds * 1000.0;
				}

				return new WorkloadIteration(operations: _pings, latencyMicros: latencyMicros);
			}

			public override async ValueTask DisposeAsync()
			{
				_command.Dispose();
				await _connection.DisposeAsync().ConfigureAwait(false);
			}
		}

		private sealed class ConnectSession : WorkloadSession
		{
			private readonly string _connectionString;
			private readonly int _connections;

			public ConnectSession(string connectionString, int connections)
			{
				_connectionString = connectionString;
				_connections = connections;
			}

			public override async Task WarmupAsync(int iterations)
			{
				// The extra connection makes sure the listener has accepted at least one connection
				// before the measured window starts.
				for (var i = 0; i <= iterations; i++)
					await OpenAndPingAsync(_connectionString).ConfigureAwait(false);
			}

			public override async Task<WorkloadIteration> RunIterationAsync()
			{
				for (var connection = 0; connection < _connections; connection++)
					await OpenAndPingAsync(_connectionString).ConfigureAwait(false);
				return new WorkloadIteration(operations: _connections);
			}

			public override ValueTask DisposeAsync() => ValueTask.CompletedTask;
		}

		private readonly struct WorkloadIteration
		{
			public WorkloadIteration(long bytes = 0, long operations = 0, double[] latencyMicros = null)
			{
				Bytes = bytes;
				Operations = operations;
				LatencyMicros = latencyMicros ?? Array.Empty<double>();
			}

			public long Bytes { get; }
			public long Operations { get; }
			public double[] LatencyMicros { get; }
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
