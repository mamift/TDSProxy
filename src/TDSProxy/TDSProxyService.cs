using System;
using System.Collections.Generic;
using System.Configuration;
using System.Linq;
using Serilog;

namespace TDSProxy
{
	/// <summary>
	/// The proxy engine: owns the listeners and knows how to start/stop/pause them.
	/// NOTE: this used to derive from <see cref="System.ServiceProcess.ServiceBase"/>, which throws
	/// <see cref="PlatformNotSupportedException"/> on anything other than Windows. The Windows service
	/// host now lives in <see cref="TDSProxyWindowsService"/>; this class runs anywhere.
	/// </summary>
	public sealed class TDSProxyService : IDisposable
	{
		static readonly ILogger log = Log.ForContext<TDSProxyService>();

		public static bool VerboseLogging { get; private set; }
		public static bool VerboseLoggingInWrapper { get; private set; }
		public static bool SkipLoginProcessing { get; private set; }
		// Internal setter so tests and benchmarks can exercise the plaintext client leg without
		// loading a configuration file or passing service command-line arguments.
		public static bool AllowUnencryptedConnections { get; internal set; }

		private readonly HashSet<TDSListener> _listeners = new HashSet<TDSListener>();

		private bool _stopRequested;

		private static Configuration.TdsProxySection? _configuration;
		// ReSharper disable once MemberCanBePrivate.Global
		public static Configuration.TdsProxySection Configuration
		{
			get 
			{
				if (null == _configuration)
					try
					{
						// GetSection returns null when the section is absent, so validate instead of returning a
						// null that every caller would dereference.
						_configuration = ConfigurationManager.GetSection("tdsProxy") as Configuration.TdsProxySection;
						if (null == _configuration)
							throw new ConfigurationErrorsException("The tdsProxy configuration section is missing or not a tdsProxy section.");
					}
					catch (Exception e)
					{
						log.Error(e, "Error reading configuration");
						throw;
					}
				return _configuration;
			}
		}

		/// <summary>
		/// Applies the command-line switches and starts the service. Listeners are read from the
		/// <c>tdsProxy</c> section of the application configuration file.
		/// </summary>
		public void Start(string[] args) => Start(args, startConfiguredListeners: true);

		/// <summary>
		/// Starts the service. Pass <paramref name="startConfiguredListeners"/> as false when the host
		/// owns the listeners -- for example a server that reads its targets from <c>appsettings.json</c>
		/// and constructs the <see cref="TDSListener"/> instances itself rather than through
		/// <c>ConfigurationManager</c>.
		/// </summary>
		public void Start(string[] args, bool startConfiguredListeners)
		{
			// NOTE: ServicePointManager.SecurityProtocol used to be logged here, but it is obsolete on
			// modern .NET and no longer influences SslStream: TLS protocol versions are negotiated per
			// connection (see the "Established ... session" log line in TDSConnection).
			log.Information("\r\n-----------------\r\nService Starting on {TargetFrameworkName}.\r\n-----------------\r\n", AppContext.TargetFrameworkName);

			if (args.Any(a => string.Equals(a, "debug", StringComparison.OrdinalIgnoreCase)))
			{
				log.Information("Calling Debugger.Break()");
				System.Diagnostics.Debugger.Break();
			}

			VerboseLogging = args.Any(a => string.Equals(a, "verbose", StringComparison.OrdinalIgnoreCase));
			if (VerboseLogging)
				log.Debug("Verbose logging is on.");

			// ReSharper disable once StringLiteralTypo
			VerboseLoggingInWrapper = args.Any(a => string.Equals(a, "wrapperverbose", StringComparison.OrdinalIgnoreCase));
			if (VerboseLoggingInWrapper)
				log.Debug("Verbose logging is on in TDS/SSL wrapper.");

			// ReSharper disable once StringLiteralTypo
			TDSProtocol.TDSPacket.DumpPackets = args.Any(a => string.Equals(a, "packetdump", StringComparison.OrdinalIgnoreCase));
			if (TDSProtocol.TDSPacket.DumpPackets)
				log.Debug("Packet dumping is on.");

			// ReSharper disable once StringLiteralTypo
			SkipLoginProcessing = args.Any(a => string.Equals(a, "skiplogin", StringComparison.OrdinalIgnoreCase));
			if (SkipLoginProcessing)
				log.Debug("Skipping login processing.");

			// ReSharper disable once StringLiteralTypo
			AllowUnencryptedConnections = args.Any(a => string.Equals(a, "allowunencrypted", StringComparison.OrdinalIgnoreCase));
			if (AllowUnencryptedConnections)
				log.Debug("Allowing unencrypted connections (but encryption must be supported because we will not allow unencrypted login).");

			_stopRequested = false;

			if (startConfiguredListeners)
			{
				try
				{
					StartListeners();
				}
				catch (ConfigurationErrorsException e)
				{
					// A host that supplies its own listeners has no tdsProxy section; only fail when we
					// were actually asked to start the configured ones.
					log.Fatal(e, "Unable to start the listeners from the tdsProxy configuration section.");
					throw;
				}
			}

			log.Information("TDSProxyService initialization complete.");
		}

		public void Stop()
		{
			log.Information("Stopping TDSProxyService");
			LogStats();
			_stopRequested = true;
			StopListeners();
			OnStopping(EventArgs.Empty);
			log.Information("\r\n----------------\r\nService stopped.\r\n----------------\r\n");
		}

		public void Dispose() => Stop();

		public bool StopRequested => _stopRequested;

		public void Pause()
		{
			StopListeners();
			log.Information("Service paused.");
		}

		public void Continue()
		{
			log.Information("Resuming service.");
			RefreshConfiguration();
			StartListeners();
		}

		public void CustomCommand(int command)
		{
			if (_stopRequested)
				return;

			switch (command)
			{
			case 200:
				LogStats();
				break;
			case 201:
				StopListeners();
				RefreshConfiguration();
				StartListeners();
				break;
			}
		}

		public event EventHandler? Stopping;

		private void OnStopping(EventArgs e) => Stopping?.Invoke(this, e);

		private void StartListeners()
		{
			foreach (Configuration.ListenerElement listenerConfig in Configuration.Listeners)
				// ReSharper disable once ObjectCreationAsStatement -- constructed object registers itself
				new TDSListener(this, listenerConfig);
		}

		private void StopListeners()
		{
			List<TDSListener> listeners;
			lock (_listeners)
				listeners = new List<TDSListener>(_listeners);

			// NOTE: listeners de-register themselves
			foreach (var listener in listeners)
				listener.Dispose();
		}

		private void RefreshConfiguration()
		{
			ConfigurationManager.RefreshSection("tdsProxy");
			_configuration = null;
		}

		private void LogStats()
		{
			log.Information("{ActiveConnectionCount} active connections ({TotalConnections} connections started since last restart, {UnclosedCollections} connections collected without being closed first)", TDSConnection.ActiveConnectionCount, TDSConnection.TotalConnections, TDSConnection.UnclosedCollections);
		}

		internal void AddListener(TDSListener listener)
		{
			lock(_listeners)
				_listeners.Add(listener);
		}

		internal void RemoveListener(TDSListener listener)
		{
			lock (_listeners)
				_listeners.Remove(listener);
		}
	}
}
