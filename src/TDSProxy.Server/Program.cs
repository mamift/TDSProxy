using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Serilog;
using TDSProxy;

namespace TDSProxy.Server
{
	/// <summary>
	/// The default way to run the proxy. Unlike the Windows service in <c>TDSProxy</c>, this host reads
	/// its targets and client connection settings from <c>appsettings.json</c> (or environment variables
	/// and the command line), which makes it usable from a container.
	/// </summary>
	public static class Program
	{
		public static async Task<int> Main(string[] args)
		{
			try
			{
				return await RunAsync(args);
			}
			catch (Exception e)
			{
				Log.Fatal(e, "The proxy server stopped because of an unhandled error.");
				return 1;
			}
			finally
			{
				await Log.CloseAndFlushAsync();
			}
		}

		private static async Task<int> RunAsync(string[] args)
		{
			// Configuration is loaded by hand rather than through Host.CreateApplicationBuilder so the
			// binding happens before Serilog starts (log lines emitted while reading settings would
			// otherwise be lost) and so a bad configuration fails with a readable message.
			var configuration = new ConfigurationBuilder()
				.SetBasePath(AppContext.BaseDirectory)
				.AddJsonFile("appsettings.json", optional: true, reloadOnChange: false)
				.AddEnvironmentVariables("TDSPROXY_")
				.AddCommandLine(args)
				.Build();

			Log.Logger = new LoggerConfiguration()
				.ReadFrom.Configuration(configuration)
				.CreateLogger();

			var options = configuration.GetSection("Proxy").Get<ProxyServerOptions>() ?? new ProxyServerOptions();
			if (options.Targets.Count == 0)
			{
				Log.Fatal("No targets are configured. Add at least one entry under Proxy:Targets in appsettings.json.");
				return 1;
			}

			using var shutdown = new CancellationTokenSource();
			using var proxy = new ProxyServer();
			proxy.Start(options);

			Log.Information("Press Ctrl+C to stop.");
			Console.CancelKeyPress += (_, e) =>
			{
				e.Cancel = true;
				shutdown.Cancel();
			};
			AppDomain.CurrentDomain.ProcessExit += (_, _) => shutdown.Cancel();

			try
			{
				await Task.Delay(Timeout.InfiniteTimeSpan, shutdown.Token);
			}
			catch (OperationCanceledException)
			{
				// Ctrl+C or SIGTERM: fall through to the orderly shutdown below.
			}

			Log.Information("Shutting down.");
			return 0;
		}
	}
}
