using System;
using System.Collections.Generic;
using System.Linq;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace TDSProxyTests
{
	/// <summary>
	/// Captures Serilog events for the duration of one test by attaching a sink to <see cref="Log.Logger"/>.
	/// Production code holds its own <c>ILogger</c> references created from the static logger, so a test
	/// that needs captured output must install this before the code under test first touches its logger.
	/// </summary>
	internal sealed class LogCapture : IDisposable
	{
		private readonly TestSink _sink = new TestSink();
		private readonly Logger _capturingLogger;
		private readonly ILogger _originalLogger;

		public LogCapture()
		{
			_originalLogger = Log.Logger;
			_capturingLogger = new LoggerConfiguration()
				.MinimumLevel.Verbose()
				.WriteTo.Sink(_sink)
				.CreateLogger();

			Log.Logger = _capturingLogger;
		}

		public IReadOnlyList<string> Messages => _sink.Messages;

		public bool Contains(string fragment) =>
			Messages.Any(m => m.IndexOf(fragment, StringComparison.OrdinalIgnoreCase) >= 0);

		public void Dispose()
		{
			Log.Logger = _originalLogger;
			_capturingLogger.Dispose();
		}

		private sealed class TestSink : ILogEventSink
		{
			private readonly List<string> _messages = new List<string>();

			public IReadOnlyList<string> Messages
			{
				get
				{
					lock (_messages)
						return _messages.ToArray();
				}
			}

			public void Emit(LogEvent logEvent)
			{
				lock (_messages)
					_messages.Add(logEvent.RenderMessage());
			}
		}
	}
}
