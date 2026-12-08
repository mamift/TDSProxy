using System;
using System.Collections.Generic;
using log4net;
using log4net.Appender;
using log4net.Core;
using log4net.Layout;
using log4net.Repository.Hierarchy;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// Captures log4net messages while a benchmark connection is established. The host uses this to
	/// confirm that each scenario really took the client- and server-leg encryption paths it claims,
	/// then removes the appender before the measured window so logging does not distort CPU numbers.
	/// </summary>
	internal sealed class BenchmarkLogCapture : IDisposable
	{
		private readonly Hierarchy _hierarchy;
		private readonly Level _originalLevel;
		private readonly CaptureAppender _appender = new CaptureAppender();

		public BenchmarkLogCapture()
		{
			_hierarchy = (Hierarchy)LogManager.GetRepository();
			_originalLevel = _hierarchy.Root.Level;
			_hierarchy.Root.Level = Level.Debug;
			_appender.Layout = new PatternLayout("%message");
			_hierarchy.Root.AddAppender(_appender);
		}

		public IReadOnlyList<string> Messages
		{
			get
			{
				lock (_appender)
					return _appender.Messages.ToArray();
			}
		}

		public void Dispose()
		{
			_hierarchy.Root.RemoveAppender(_appender);
			_hierarchy.Root.Level = _originalLevel;
		}

		private sealed class CaptureAppender : AppenderSkeleton
		{
			public List<string> Messages { get; } = new List<string>();

			protected override void Append(LoggingEvent loggingEvent)
			{
				var message = loggingEvent.MessageObject?.ToString() ?? loggingEvent.RenderedMessage ?? string.Empty;
				lock (this)
					Messages.Add(message);
			}
		}
	}
}
