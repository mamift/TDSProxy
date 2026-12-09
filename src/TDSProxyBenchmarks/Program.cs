using System;
using System.Threading.Tasks;

namespace TDSProxyBenchmarks
{
	internal static class Program
	{
		private static async Task<int> Main(string[] args)
		{
			try
			{
				var options = BenchmarkOptions.Parse(args);
				if (options.ShowHelp)
				{
					Console.WriteLine(BenchmarkOptions.Usage);
					return 0;
				}

				if (options.Serve)
					return BenchmarkProxyServer.Run(options);
				return options.Client
					? await BenchmarkClient.RunAsync(options)
					: await BenchmarkHost.RunAsync(options);
			}
			catch (Exception e)
			{
				Console.Error.WriteLine(e);
				return 1;
			}
		}
	}
}
