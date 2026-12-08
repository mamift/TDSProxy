using System;
using System.Collections.Generic;
using System.Linq;
using TDSProxy.Configuration;

namespace TDSProxyBenchmarks
{
	internal enum ClientEncryptionMode
	{
		None,
		Mandatory,
		Strict
	}

	/// <summary>
	/// One combination of client-leg and server-leg encryption. A scenario with no
	/// <see cref="ServerEncryption"/> connects the client directly to SQL Server and skips the proxy.
	/// </summary>
	internal sealed class BenchmarkScenario
	{
		public BenchmarkScenario(string id, string description, ClientEncryptionMode clientEncryption,
		                         ServerEncryptionMode? serverEncryption)
		{
			Id = id;
			Description = description;
			ClientEncryption = clientEncryption;
			ServerEncryption = serverEncryption;
		}

		public string Id { get; }
		public string Description { get; }
		public ClientEncryptionMode ClientEncryption { get; }
		public ServerEncryptionMode? ServerEncryption { get; }
		public bool UsesProxy => ServerEncryption.HasValue;

		/// <summary>The listener port assigned by the host, or zero for a direct scenario.</summary>
		public int ProxyPort { get; set; }

		public static IReadOnlyList<BenchmarkScenario> All { get; } = new[]
		{
			new BenchmarkScenario("plaintext", "no TLS on either leg", ClientEncryptionMode.None, ServerEncryptionMode.Optional),
			new BenchmarkScenario("tds7-client", "7.x TLS client leg, plaintext server leg", ClientEncryptionMode.Mandatory, ServerEncryptionMode.Optional),
			new BenchmarkScenario("strict-client", "TDS 8.0 strict client leg, plaintext server leg", ClientEncryptionMode.Strict, ServerEncryptionMode.Optional),
			new BenchmarkScenario("tds7-server", "plaintext client leg, 7.x TLS server leg", ClientEncryptionMode.None, ServerEncryptionMode.Mandatory),
			new BenchmarkScenario("strict-server", "plaintext client leg, TDS 8.0 strict server leg", ClientEncryptionMode.None, ServerEncryptionMode.Strict),
			new BenchmarkScenario("tds7-both", "7.x TLS on both legs", ClientEncryptionMode.Mandatory, ServerEncryptionMode.Mandatory),
			new BenchmarkScenario("strict-both", "TDS 8.0 strict on both legs", ClientEncryptionMode.Strict, ServerEncryptionMode.Strict),
			new BenchmarkScenario("direct-plaintext", "direct to SQL Server, no TLS", ClientEncryptionMode.None, null),
			new BenchmarkScenario("direct-strict", "direct to SQL Server, TDS 8.0 strict", ClientEncryptionMode.Strict, null)
		};

		public static BenchmarkScenario Find(string id) =>
			All.FirstOrDefault(scenario => string.Equals(scenario.Id, id, StringComparison.OrdinalIgnoreCase))
			?? throw new ArgumentException($"Unknown scenario '{id}'. Known scenarios: {string.Join(", ", All.Select(scenario => scenario.Id))}.");
	}
}
