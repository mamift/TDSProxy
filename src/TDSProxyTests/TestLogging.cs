using System;
using Microsoft.Extensions.Configuration;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Serilog;

namespace TDSProxyTests
{
	/// <summary>
	/// Configures the process-wide Serilog logger once for the whole test assembly, using
	/// <c>serilog.json</c> the same way the proxy executable uses <c>appsettings.json</c>.
	/// </summary>
	/// <remarks>
	/// <see cref="CapturingSink"/> is attached here, before any production type creates its
	/// <c>static readonly ILogger</c>, because a Serilog logger is bound at creation time: swapping
	/// <see cref="Log.Logger"/> later would not reach loggers that are already cached in static fields.
	/// </remarks>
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
				.WriteTo.Sink(CapturingSink.Instance)
				.CreateLogger();
		}

		[AssemblyCleanup]
		public static void AssemblyCleanup() => Log.CloseAndFlush();
	}
}
