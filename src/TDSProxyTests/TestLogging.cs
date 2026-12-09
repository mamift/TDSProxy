using System;
using System.IO;
using Microsoft.Extensions.Configuration;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Serilog;

namespace TDSProxyTests
{
	/// <summary>
	/// Configures the process-wide Serilog logger once for the whole test assembly, using
	/// <c>serilog.json</c> the same way the proxy executable uses <c>appsettings.json</c>.
	/// Integration tests are the only consumers: unit tests that need captured output install
	/// <see cref="LogCapture"/> instead.
	/// </summary>
	[TestClass]
	public static class TestLogging
	{
		[AssemblyInitialize]
		public static void AssemblyInitialize(TestContext testContext)
		{
			var configuration = new ConfigurationBuilder()
				.SetBasePath(AppContext.BaseDirectory)
				.AddJsonFile("serilog.json", optional: true)
				.Build();

			Log.Logger = new LoggerConfiguration()
				.ReadFrom.Configuration(configuration)
				.CreateLogger();
		}

		[AssemblyCleanup]
		public static void AssemblyCleanup() => Log.CloseAndFlush();
	}
}
