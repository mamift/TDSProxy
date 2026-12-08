using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// Controls the proxy process: starts it with the scenario list, exposes its listener ports and CPU
	/// time, and toggles its log capture. The proxy's CPU time is the authoritative proxy measurement;
	/// the host only orchestrates client processes and therefore contributes no CPU to it.
	/// </summary>
	internal sealed class BenchmarkProxyProcess : IAsyncDisposable
	{
		private static readonly TimeSpan ReadyTimeout = TimeSpan.FromMinutes(2);

		private readonly Process _process;
		private readonly StreamWriter _input;
		private readonly StreamReader _output;

		private BenchmarkProxyProcess(Process process, StreamWriter input, StreamReader output,
		                              IReadOnlyDictionary<string, int> ports)
		{
			_process = process;
			_input = input;
			_output = output;
			Ports = ports;
		}

		public IReadOnlyDictionary<string, int> Ports { get; }

		public TimeSpan TotalProcessorTime => _process.TotalProcessorTime;

		public static async Task<BenchmarkProxyProcess> StartAsync(string certificatePath, string certificatePassword,
		                                                           int sqlServerPort, IEnumerable<BenchmarkScenario> scenarios)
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
			startInfo.ArgumentList.Add(typeof(BenchmarkProxyProcess).Assembly.Location);
			startInfo.ArgumentList.Add("--serve");
			startInfo.ArgumentList.Add("--cert");
			startInfo.ArgumentList.Add(certificatePath);
			startInfo.ArgumentList.Add("--cert-password");
			startInfo.ArgumentList.Add(certificatePassword);
			startInfo.ArgumentList.Add("--sql-port");
			startInfo.ArgumentList.Add(sqlServerPort.ToString(System.Globalization.CultureInfo.InvariantCulture));
			startInfo.ArgumentList.Add("--scenarios");
			startInfo.ArgumentList.Add(string.Join(",", scenarios.Select(scenario => scenario.Id)));

			var process = Process.Start(startInfo) ??
			              throw new InvalidOperationException("Could not start the proxy process.");
			var input = process.StandardInput;
			var output = process.StandardOutput;
			var error = process.StandardError.ReadToEndAsync();
			try
			{
				var line = await output.ReadLineAsync().WaitAsync(ReadyTimeout).ConfigureAwait(false);
				if (line == null)
					throw new InvalidOperationException("The proxy process exited before it was ready." + Environment.NewLine + await error.ConfigureAwait(false));
				if (!line.StartsWith("READY ", StringComparison.Ordinal))
					throw new InvalidOperationException($"The proxy process returned an unexpected greeting: {line}");
				var ports = JsonSerializer.Deserialize<Dictionary<string, int>>(line.Substring("READY ".Length)) ??
				            throw new InvalidOperationException("The proxy process did not return its listener ports.");
				return new BenchmarkProxyProcess(process, input, output, ports);
			}
			catch
			{
				TryKill(process);
				process.Dispose();
				throw;
			}
		}

		public async Task StartCaptureAsync()
		{
			await _input.WriteLineAsync("logging on").ConfigureAwait(false);
			await _input.FlushAsync().ConfigureAwait(false);
		}

		public async Task<IReadOnlyList<string>> GetLogsAsync()
		{
			await _input.WriteLineAsync("logs").ConfigureAwait(false);
			await _input.FlushAsync().ConfigureAwait(false);
			var line = await _output.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
			if (line == null || !line.StartsWith("LOGS ", StringComparison.Ordinal))
				throw new InvalidOperationException($"The proxy process did not return its captured log messages: {line}");
			var json = Encoding.UTF8.GetString(Convert.FromBase64String(line.Substring("LOGS ".Length)));
			return JsonSerializer.Deserialize<string[]>(json) ?? Array.Empty<string>();
		}

		public async ValueTask DisposeAsync()
		{
			try
			{
				if (!_process.HasExited)
				{
					await _input.WriteLineAsync("quit").ConfigureAwait(false);
					await _input.FlushAsync().ConfigureAwait(false);
					_input.Close();
					using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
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
			catch (Exception)
			{
				TryKill(_process);
			}
			finally
			{
				_process.Dispose();
			}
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
