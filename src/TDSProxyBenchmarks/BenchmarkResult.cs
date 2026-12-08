using System;
using System.Collections.Generic;
using System.Linq;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// One scenario/workload measurement. The per-iteration arrays come from the client; the proxy CPU
	/// is measured by the host process for the same wall-clock window.
	/// </summary>
	internal sealed class BenchmarkResult
	{
		public BenchmarkResult(BenchmarkScenario scenario, string workload, string clientLeg, string serverLeg,
		                       double proxyCpuMs, double[] elapsedMs, double[] clientCpuMs, long bytes, long operations,
		                       double[] latencyMicros)
		{
			Scenario = scenario;
			Workload = workload;
			ClientLeg = clientLeg;
			ServerLeg = serverLeg;
			ProxyCpuMs = proxyCpuMs;
			ElapsedMs = elapsedMs;
			ClientCpuMs = clientCpuMs;
			Bytes = bytes;
			Operations = operations;
			LatencyMicros = latencyMicros;
		}

		public BenchmarkScenario Scenario { get; }
		public string Workload { get; }
		public string ClientLeg { get; }
		public string ServerLeg { get; }
		public double ProxyCpuMs { get; }
		public double[] ElapsedMs { get; }
		public double[] ClientCpuMs { get; }
		public long Bytes { get; }
		public long Operations { get; }
		public double[] LatencyMicros { get; }

		public double BytesPerIteration => ElapsedMs.Length == 0 ? 0 : Bytes / (double)ElapsedMs.Length;
		public double OperationsPerIteration => ElapsedMs.Length == 0 ? 0 : Operations / (double)ElapsedMs.Length;

		public double MedianElapsedMs => Statistics.Median(ElapsedMs);

		public double MedianThroughputMegabytesPerSecond =>
			Statistics.Median(ElapsedMs.Select(ms => BytesPerIteration / (1024.0 * 1024.0) / (ms / 1000.0)));

		public double ProxyCpuMsPerMegabyte =>
			Bytes == 0 ? double.NaN : ProxyCpuMs / (Bytes / (1024.0 * 1024.0));

		public double ClientCpuMsPerMegabyte =>
			Bytes == 0 ? double.NaN : ClientCpuMs.Sum() / (Bytes / (1024.0 * 1024.0));

		public double MedianMicrosecondsPerOperation =>
			Statistics.Median(ElapsedMs.Select(ms => ms * 1000.0 / OperationsPerIteration));

		public double ProxyCpuMicrosecondsPerOperation =>
			Operations == 0 ? double.NaN : ProxyCpuMs * 1000.0 / Operations;

		public double ClientCpuMicrosecondsPerOperation =>
			Operations == 0 ? double.NaN : ClientCpuMs.Sum() * 1000.0 / Operations;

		public double MedianMillisecondsPerOperation =>
			Statistics.Median(ElapsedMs.Select(ms => ms / OperationsPerIteration));

		public double ProxyCpuMillisecondsPerOperation =>
			Operations == 0 ? double.NaN : ProxyCpuMs / Operations;

		public double ClientCpuMillisecondsPerOperation =>
			Operations == 0 ? double.NaN : ClientCpuMs.Sum() / Operations;

		public double P95LatencyMicroseconds => Statistics.Percentile(LatencyMicros, 0.95);
	}

	internal static class Statistics
	{
		public static double Median(IEnumerable<double> values)
		{
			var sorted = values.Where(value => !double.IsNaN(value)).OrderBy(value => value).ToArray();
			if (sorted.Length == 0)
				return double.NaN;
			if (sorted.Length % 2 == 1)
				return sorted[sorted.Length / 2];
			return (sorted[sorted.Length / 2 - 1] + sorted[sorted.Length / 2]) / 2.0;
		}

		public static double Percentile(IEnumerable<double> values, double percentile)
		{
			var sorted = values.Where(value => !double.IsNaN(value)).OrderBy(value => value).ToArray();
			if (sorted.Length == 0)
				return double.NaN;
			var rank = (sorted.Length - 1) * percentile;
			var low = (int)Math.Floor(rank);
			var high = (int)Math.Ceiling(rank);
			if (low == high)
				return sorted[low];
			return sorted[low] + (sorted[high] - sorted[low]) * (rank - low);
		}
	}
}
