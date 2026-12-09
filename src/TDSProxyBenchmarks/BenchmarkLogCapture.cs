using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// Captures Serilog messages while a benchmark connection is established. The host uses this to
	/// confirm that each scenario really took the client- and server-leg encryption paths it claims,
	/// then removes the sink before the measured window so logging does not distort CPU numbers.
	/// </summary>
	internal sealed class BenchmarkLogCapture : IDisposable
	{
		private readonly CaptureSink _sink = new CaptureSink();
		private readonly Logger _capturingLogger;
		private readonly ILogger _originalLogger;

		public BenchmarkLogCapture()
		{
			_originalLogger = Log.Logger;
			_capturingLogger = new LoggerConfiguration()
				.MinimumLevel.Verbose()
				.WriteTo.Sink(_sink)
				.CreateLogger();

			Log.Logger = _capturingLogger;
		}

		public IReadOnlyList<string> Messages => _sink.Messages;

		public void Dispose()
		{
			Log.Logger = _originalLogger;
			_capturingLogger.Dispose();
		}

		private sealed class CaptureSink : ILogEventSink
		{
			private readonly ConcurrentQueue<string> _messages = new ConcurrentQueue<string>();

			public IReadOnlyList<string> Messages => _messages.ToArray();

			public void Emit(LogEvent logEvent) => _messages.Enqueue(logEvent.RenderMessage());
		}
	}
}
