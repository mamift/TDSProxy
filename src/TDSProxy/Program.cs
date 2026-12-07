using System;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Threading;

namespace TDSProxy
{
	static class Program
	{
		/// <summary>
		/// The main entry point for the application.
		/// </summary>
		static void Main(string[] args)
		{
			Environment.CurrentDirectory = AppContext.BaseDirectory;

			ConfigureLogging();

			if (!ShouldRunInteractively(args))
			{
				ServiceBase.Run(new TDSProxyWindowsService(new TDSProxyService()));
				return;
			}

			using (var service = new TDSProxyService())
			{
				service.Start(args);
				WaitForShutdownRequest();
			}
		}

		/// <summary>
		/// log4net no longer reliably discovers the assembly level
		/// <c>[XmlConfigurator(ConfigFileExtension = "log4net.config")]</c> attribute on modern .NET
		/// (it derives the file name from Assembly.GetEntryAssembly().CodeBase, which is unsupported),
		/// so configure it from the file that sits next to the binary instead.
		/// </summary>
		private static void ConfigureLogging()
		{
			var configFile = Path.Combine(AppContext.BaseDirectory, "log4net.config");
			if (File.Exists(configFile))
				log4net.Config.XmlConfigurator.Configure(new FileInfo(configFile));
		}

		/// <summary>
		/// On .NET Framework, <see cref="Environment.UserInteractive"/> told us whether we were started
		/// by the service control manager. Modern .NET hard-codes it to <c>true</c>, so fall back to
		/// "is a console attached?", which is what really distinguishes the two cases: an SCM-launched
		/// process has no console, so its standard handles are redirected/absent.
		/// Pass <c>console</c> on the command line to force interactive mode (handy when running
		/// under a debugger or from a script with redirected I/O).
		/// </summary>
		private static bool ShouldRunInteractively(string[] args)
		{
			if (!OperatingSystem.IsWindows())
				return true; // ServiceBase is Windows-only, so this must be the interactive path

			if (args.Any(a => string.Equals(a, "console", StringComparison.OrdinalIgnoreCase)))
				return true;

			return !Console.IsInputRedirected;
		}

		/// <summary>
		/// Press ESC to stop when we own a real console (the .NET Framework behaviour). When stdin is
		/// redirected - a headless or hosted launch - just block until the process is signalled instead
		/// of blowing up in <see cref="Console.ReadKey"/>.
		/// </summary>
		private static void WaitForShutdownRequest()
		{
			if (Console.IsInputRedirected)
			{
				using (var shutdownRequested = new ManualResetEventSlim(false))
				{
					Console.CancelKeyPress += (sender, e) =>
						{
							e.Cancel = true; // We'll shut down gracefully ourselves
							shutdownRequested.Set();
						};
					shutdownRequested.Wait();
				}

				return;
			}

			Console.Write("Press ESC to end...");
			while (Console.ReadKey(false).Key != ConsoleKey.Escape) {}
		}
	}
}
