using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// A benchmark client process. The child opens its connection and runs the warmup iterations, then
	/// prints READY and waits for a "go" line. The host resets its CPU baseline at that point, so the
	/// measured window contains only the data path, not connection setup, JIT or warmup traffic.
	/// </summary>
	internal sealed class BenchmarkChildProcess : IAsyncDisposable
	{
		private static readonly TimeSpan ReadyTimeout = TimeSpan.FromMinutes(2);
		private static readonly TimeSpan ResultTimeout = TimeSpan.FromMinutes(10);

		private readonly Process _process;
		private readonly StreamWriter _input;
		private readonly StreamReader _output;
		private readonly Task<string> _error;

		private BenchmarkChildProcess(Process process, StreamWriter input, StreamReader output, Task<string> error)
		{
			_process = process;
			_input = input;
			_output = output;
			_error = error;
		}

		public static async Task<BenchmarkChildProcess> StartAsync(BenchmarkScenario scenario, string workload,
		                                                          int concurrency, BenchmarkOptions options,
		                                                          int sqlServerPort)
		{
			var startInfo = new ProcessStartInfo
			{
				FileName = DotnetHost,
				UseShellExecute = false,
				RedirectStandardInput = true,
				RedirectStandardOutput = true,
				RedirectStandardError = true,
				CreateNoWindow = true
			};
			startInfo.ArgumentList.Add(typeof(BenchmarkChildProcess).Assembly.Location);
			AddArguments(startInfo.ArgumentList, scenario, workload, concurrency, options, sqlServerPort);

			var process = Process.Start(startInfo) ??
			              throw new InvalidOperationException("Could not start the benchmark client process.");
			var input = process.StandardInput;
			var output = process.StandardOutput;
			var error = process.StandardError.ReadToEndAsync();
			try
			{
				while (true)
				{
					var line = await output.ReadLineAsync().WaitAsync(ReadyTimeout).ConfigureAwait(false);
					if (line == null)
						throw new InvalidOperationException(
							"Benchmark client exited before it was ready." + Environment.NewLine + await error.ConfigureAwait(false));
					if (line == "READY")
						return new BenchmarkChildProcess(process, input, output, error);
				}
			}
			catch
			{
				TryKill(process);
				process.Dispose();
				throw;
			}
		}

		public async Task<string> RunAsync()
		{
			await _input.WriteLineAsync("go").ConfigureAwait(false);
			await _input.FlushAsync().ConfigureAwait(false);

			string result;
			try
			{
				result = await _output.ReadLineAsync().WaitAsync(ResultTimeout).ConfigureAwait(false);
			}
			catch (TimeoutException)
			{
				TryKill(_process);
				throw new InvalidOperationException($"Benchmark client did not return a result within {ResultTimeout}.");
			}

			await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
			var error = await _error.ConfigureAwait(false);
			if (_process.ExitCode != 0 || string.IsNullOrEmpty(result))
				throw new InvalidOperationException(
					$"Benchmark client failed with exit code {_process.ExitCode}." + Environment.NewLine + error);
			return result;
		}

		public async ValueTask DisposeAsync()
		{
			try
			{
				if (!_process.HasExited)
				{
					// Closing stdin makes the child return from Console.In.ReadLine() and exit cleanly.
					try
					{
						_input.Close();
					}
					catch (IOException)
					{
						// The child may have closed its end of the pipe between the exit check and the close.
					}
					using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
					try
					{
						await _process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
					}
					catch (OperationCanceledException)
					{
						TryKill(_process);
					}
				}
			}
			finally
			{
				_process.Dispose();
			}
		}

		private static void AddArguments(ICollection<string> arguments, BenchmarkScenario scenario, string workload,
		                                 int concurrency, BenchmarkOptions options, int sqlServerPort)
		{
			void Add(string name, object value)
			{
				arguments.Add(name);
				arguments.Add(Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture));
			}

			arguments.Add("--client");
			if (scenario.UsesProxy)
				Add("--port", scenario.ProxyPort);
			else
				Add("--data-source", $"127.0.0.1,{sqlServerPort}");
			Add("--encrypt", scenario.ClientEncryption.ToString().ToLowerInvariant());
			Add("--workload", workload);
			Add("--warmups", options.Warmups);
			Add("--iterations", options.Iterations);
			Add("--payload-rows", options.PayloadRows);
			Add("--payload-bytes", options.PayloadBytes);
			Add("--upload-bytes", options.UploadBytes);
			Add("--pings", options.Pings);
			Add("--connections", options.Connections);
			Add("--concurrency", concurrency);
			Add("--packet-size", options.PacketSize);
			Add("--database", options.Database);
			Add("--user", options.User);
			Add("--password", options.Password);
			if (!string.IsNullOrEmpty(options.ServerCertificate))
				Add("--server-cert", options.ServerCertificate);
		}

		private static string DotnetHost
		{
			get
			{
				var processPath = Environment.ProcessPath;
				if (!string.IsNullOrEmpty(processPath) &&
				    string.Equals(Path.GetFileNameWithoutExtension(processPath), "dotnet", StringComparison.OrdinalIgnoreCase))
					return processPath;
				return "dotnet";
			}
		}

		private static void TryKill(Process process)
		{
			try
			{
				if (!process.HasExited)
					process.Kill(true);
			}
			catch (Exception)
			{
				// Best effort cleanup only.
			}
		}
	}
}
