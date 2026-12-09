using System;
using System.Collections.Generic;
using System.IO;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting.Display;

namespace TDSProxyTests
{
	/// <summary>
	/// Captures Serilog messages for the duration of one test.
	/// </summary>
	/// <remarks>
	/// Unlike log4net, which resolved <c>ILog</c> through a shared repository on every call, a Serilog
	/// <c>ILogger</c> is bound when it is created. Production types hold <c>static readonly ILogger</c>
	/// fields, so a test cannot swap <see cref="Serilog.Log.Logger"/> underneath them: the sink has to be
	/// part of the pipeline from the start. <see cref="CapturingSink"/> is therefore registered once by
	/// <see cref="TestLogging"/> and this class only switches its collection on and off.
	/// </remarks>
	internal sealed class LogCapture : IDisposable
	{
		public LogCapture() => CapturingSink.Instance.Begin();

		public IReadOnlyList<string> Messages => CapturingSink.Instance.Messages;

		public void Dispose() => CapturingSink.Instance.End();
	}

	/// <summary>
	/// Keeps a consumer generation of Serilog events in memory. It is always attached to the logger but
	/// records nothing until a <see cref="LogCapture"/> is active, so ordinary unit tests do not pay for it.
	/// </summary>
	internal sealed class CapturingSink : ILogEventSink
	{
		public static readonly CapturingSink Instance = new CapturingSink();

		private static readonly MessageTemplateTextFormatter TextFormatter = new MessageTemplateTextFormatter("{Message:l}");

		private readonly List<string> _messages = new List<string>();
		private int _activeCaptures;

		private CapturingSink()
		{
		}

		public IReadOnlyList<string> Messages
		{
			get
			{
				lock (_messages)
					return _messages.ToArray();
			}
		}

		internal void Begin()
		{
			lock (_messages)
			{
				_messages.Clear();
				_activeCaptures++;
			}
		}

		internal void End()
		{
			lock (_messages)
				if (_activeCaptures > 0)
					_activeCaptures--;
		}

		public void Emit(LogEvent logEvent)
		{
			lock (_messages)
			{
				if (_activeCaptures <= 0)
					return;

				// Render with {Message:l} rather than LogEvent.RenderMessage(): the latter stringifies
				// string properties with surrounding quotes, so a test looking for "Established TDS 8.0
				// strict TLS session with server" would never match the quoted rendering. The literal
				// formatter is also what the console sink writes, so assertions read the same text a
				// human sees in the log.
				var writer = new StringWriter();
				TextFormatter.Format(logEvent, writer);
				_messages.Add(writer.ToString().TrimEnd());
			}
		}
	}
}
