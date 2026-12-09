using System;
using System.Collections.Generic;
using log4net;
using log4net.Appender;
using log4net.Core;
using log4net.Layout;
using log4net.Repository.Hierarchy;

namespace TDSProxyTests
{
	/// <summary>Captures log4net messages for the duration of one test.</summary>
	internal sealed class LogCapture : IDisposable
	{
		private readonly Hierarchy _hierarchy;
		private readonly Level _originalLevel;
		private readonly TestAppender _appender = new TestAppender();

		public LogCapture()
		{
			_hierarchy = (Hierarchy)LogManager.GetRepository();
			_originalLevel = _hierarchy.Root.Level;
			_hierarchy.Root.Level = Level.Debug;
			_appender.Layout = new PatternLayout("%message");
			_hierarchy.Root.AddAppender(_appender);
		}

		public IReadOnlyList<string> Messages => _appender.Messages;

		public void Dispose()
		{
			_hierarchy.Root.RemoveAppender(_appender);
			_hierarchy.Root.Level = _originalLevel;
		}

		private sealed class TestAppender : AppenderSkeleton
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

			protected override void Append(LoggingEvent loggingEvent)
			{
				var message = loggingEvent.MessageObject?.ToString() ?? loggingEvent.RenderedMessage ?? string.Empty;
				lock (_messages)
					_messages.Add(message);
			}
		}
	}
}
