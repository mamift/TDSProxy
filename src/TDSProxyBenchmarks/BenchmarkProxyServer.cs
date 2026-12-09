using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using SampleAuthenticator;
using Serilog;
using TDSProxy;
using TDSProxy.Configuration;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// The proxy under test, running in its own process so the benchmark can read its CPU time without
	/// Testcontainers, Docker and the benchmark's own pipe handling mixed in. The host controls logging
	/// over stdin: "logging on" captures the next connection's log messages, "logs" returns them and
	/// switches logging off again, and "quit" shuts the listeners down.
	/// </summary>
	internal static class BenchmarkProxyServer
	{
		public static int Run(BenchmarkOptions options)
		{
			var certificate = X509CertificateLoader.LoadPkcs12FromFile(options.CertificatePath,
				options.CertificatePassword, X509KeyStorageFlags.Exportable);
			ConfigureLogging();
			TDSProxyService.AllowUnencryptedConnections = true;

			var service = new TDSProxyService();
			var listeners = new List<TDSListener>();
			BenchmarkLogCapture capture = null;
			try
			{
				var ports = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
				foreach (var id in options.Scenarios)
				{
					var scenario = BenchmarkScenario.Find(id);
					if (!scenario.UsesProxy)
						continue;
					var listener = CreateListener(service, scenario, certificate, (ushort)options.SqlPort);
					ports[scenario.Id] = listener.LocalEndPoint.Port;
					listeners.Add(listener);
				}

				Console.WriteLine("READY " + JsonSerializer.Serialize(ports));
				Console.Out.Flush();

				// Read commands on a dedicated blocking thread. Console.In.ReadLineAsync() on a pipe
				// polls on some runtimes, which shows up as idle CPU in the proxy measurements.
				var commands = new BlockingCollection<string>();
				var controlThread = new Thread(() =>
				{
					try
					{
						string line;
						while ((line = Console.In.ReadLine()) != null)
						{
							commands.Add(line);
							if (line == "quit")
								break;
						}
					}
					finally
					{
						commands.CompleteAdding();
					}
				})
				{
					IsBackground = true,
					Name = "benchmark-control"
				};
				controlThread.Start();

				foreach (var command in commands.GetConsumingEnumerable())
				{
					if (command == "quit")
						return 0;
					switch (command)
					{
						case "logging on":
							capture?.Dispose();
							capture = new BenchmarkLogCapture();
							break;
						case "logs":
							var messages = capture?.Messages ?? Array.Empty<string>();
							capture?.Dispose();
							capture = null;
							Console.WriteLine("LOGS " + Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(messages))));
							Console.Out.Flush();
							break;
					}
				}

				return 0;
			}
			finally
			{
				capture?.Dispose();
				foreach (var listener in listeners)
					listener.Dispose();
				service.Dispose();
				certificate.Dispose();
			}
		}

		private static TDSListener CreateListener(TDSProxyService service, BenchmarkScenario scenario,
		                                          X509Certificate2 certificate, ushort sqlServerPort)
		{
			var configuration = new ListenerElement
			{
				Name = "benchmark-" + scenario.Id,
				ListenOnPort = 0,
				ForwardToHost = "127.0.0.1",
				ForwardToPort = sqlServerPort,
				SslCertStoreName = StoreName.My,
				SslCertStoreLocation = StoreLocation.CurrentUser,
				SslCertSubjectThumbprint = certificate.Thumbprint,
				ServerEncryptionName = scenario.ServerEncryption.Value.ToString().ToLowerInvariant(),
				ServerTrustCertificate = true,
				RequireClientTds8 = false
			};
			configuration.Authenticators.Add(new AuthenticatorElement
			{
				Name = "benchmark",
				Dll = typeof(SampleAuthenticator.SampleAuthenticator).Assembly.Location,
				Class = typeof(SampleAuthenticator.SampleAuthenticator).FullName
			});

			var listener = new TDSListener(service, configuration, certificate);
			if (listener.LocalEndPoint == null)
				throw new InvalidOperationException($"The listener for scenario '{scenario.Id}' did not start.");
			return listener;
		}

		/// <summary>
		/// Nothing is written until <see cref="BenchmarkLogCapture"/> swaps in a capturing logger:
		/// the measured window must not pay for sink I/O.
		/// </summary>
		private static void ConfigureLogging()
		{
			Log.Logger = new LoggerConfiguration().CreateLogger();
		}
	}
}
