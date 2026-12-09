using System;
using System.Collections.Generic;
using System.Linq;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// One scenario/workload measurement. The per-iteration arrays come from the client; the proxy CPU
	/// is measured by the host process for the same wall-clock window. A measurement covers one or more
	/// concurrent client connections, so <see cref="AggregateMegabytesPerSecond"/> describes the whole
	/// result while the per-client figures divide it by <see cref="Concurrency"/>.
	/// </summary>
	internal sealed class BenchmarkResult
	{
		public BenchmarkResult(BenchmarkScenario scenario, string workload, int concurrency, string clientLeg,
		                       string serverLeg, double proxyCpuMs, double wallMs, double[] elapsedMs,
		                       double[] clientCpuMs, long bytes, long operations, double[] latencyMicros)
		{
			Scenario = scenario;
			Workload = workload;
			Concurrency = concurrency;
			ClientLeg = clientLeg;
			ServerLeg = serverLeg;
			ProxyCpuMs = proxyCpuMs;
			WallMs = wallMs;
			ElapsedMs = elapsedMs;
			ClientCpuMs = clientCpuMs;
			Bytes = bytes;
			Operations = operations;
			LatencyMicros = latencyMicros;
		}

		public BenchmarkScenario Scenario { get; }
		public string Workload { get; }
		public int Concurrency { get; }
		public string ClientLeg { get; }
		public string ServerLeg { get; }
		public double ProxyCpuMs { get; }
		public double WallMs { get; }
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

		public double MedianLatencyMicroseconds => Statistics.Median(LatencyMicros);

		/// <summary>
		/// Median per-iteration throughput, so a single slow or fast iteration does not dominate the
		/// aggregate. For one client this is exactly <see cref="MedianThroughputMegabytesPerSecond"/>.
		/// </summary>
		public double AggregateMegabytesPerSecond => MedianThroughputMegabytesPerSecond;

		public double PerClientMegabytesPerSecond =>
			Concurrency <= 0 ? double.NaN : AggregateMegabytesPerSecond / Concurrency;

		/// <summary>Median per-iteration operations per second across all clients.</summary>
		public double AggregateOperationsPerSecond =>
			ElapsedMs.Length == 0
				? double.NaN
				: Statistics.Median(ElapsedMs.Select(ms => OperationsPerIteration / (ms / 1000.0)));

		public double ProxyCpuCores => WallMs <= 0 || double.IsNaN(ProxyCpuMs) ? double.NaN : ProxyCpuMs / WallMs;

		public double ClientCpuCores => WallMs <= 0 ? double.NaN : ClientCpuMs.Sum() / WallMs;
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
