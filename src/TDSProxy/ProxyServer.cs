using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Serilog;
using TDSProxy.Configuration;

namespace TDSProxy
{
	/// <summary>
	/// Owns a set of listeners built from <see cref="ProxyServerOptions"/> rather than from
	/// <c>ConfigurationManager</c>, so a host can drive the proxy from <c>appsettings.json</c> and run it
	/// in a container. This is what the bundled <c>TDSProxy.Server</c> application uses.
	/// </summary>
	public sealed class ProxyServer : IDisposable
	{
		private static readonly ILogger Log = Serilog.Log.ForContext<ProxyServer>();

		private readonly TDSProxyService _service = new TDSProxyService();
		private readonly List<TDSListener> _listeners = new List<TDSListener>();
		private readonly List<X509Certificate2> _certificates = new List<X509Certificate2>();
		private bool _started;
		private bool _stopped;

		/// <summary>
		/// Starts one listener per target. The client-leg certificate is loaded once and shared, because
		/// loading a PFX per target would leak handles and slow startup for no benefit.
		/// </summary>
		public void Start(ProxyServerOptions options)
		{
			if (options == null)
				throw new ArgumentNullException(nameof(options));

			var certificate = ProxyCertificateLoader.Load(options.ClientConnection);
			_certificates.Add(certificate);
			Start(options, certificate);
		}

		/// <summary>
		/// Starts using an already-loaded client-leg certificate. The caller keeps ownership: the
		/// certificate is not disposed by <see cref="Stop"/>, which keeps the in-memory certificates used
		/// by tests alive for the life of the test class.
		/// </summary>
		public void Start(ProxyServerOptions options, X509Certificate2 certificate)
		{
			if (options == null)
				throw new ArgumentNullException(nameof(options));
			if (certificate == null)
				throw new ArgumentNullException(nameof(certificate));
			if (_started)
				throw new InvalidOperationException("The proxy server has already been started.");
			_started = true;

			TDSProxyService.AllowUnencryptedConnections = options.ClientConnection.AllowUnencryptedConnections;

			// Listeners are supplied by this class, so the service must not go looking for a tdsProxy
			// section in an application configuration file that this host never uses.
			_service.Start(Array.Empty<string>(), startConfiguredListeners: false);

			foreach (var target in options.Targets)
				_listeners.Add(CreateListener(options.ClientConnection, target, certificate));

			Log.Information("Proxy server started with {ListenerCount} listener(s)", _listeners.Count);
		}

		private TDSListener CreateListener(ClientConnectionOptions client, ProxyTargetOptions target,
		                                   X509Certificate2 certificate)
		{
			var configuration = new ListenerElement
			{
				Name = target.Name,
				ListenOnPort = target.ListenOnPort ?? client.ListenOnPort,
				ForwardToHost = target.ForwardToHost,
				ForwardToPort = target.ForwardToPort,
				ServerEncryptionName = target.ServerEncryption.ToString().ToLowerInvariant(),
				ServerTrustCertificate = target.ServerTrustCertificate,
				ServerHostNameInCertificate = target.ServerHostNameInCertificate,
				RequireClientTds8 = client.RequireClientTds8,
				// The certificate is passed to the constructor, so the store settings are not consulted;
				// keep them at their defaults rather than inventing a thumbprint.
				SslCertStoreName = StoreName.My,
				SslCertStoreLocation = StoreLocation.CurrentUser
			};
			if (client.BindToAddress != null)
				configuration.BindToAddress = client.BindToAddress;

			if (client.Authenticators.Count == 0)
				throw new InvalidOperationException(
					$"No authenticators are configured for target '{target.Name}'. Add at least one entry under " +
					$"{nameof(ProxyServerOptions.ClientConnection)}:{nameof(ClientConnectionOptions.Authenticators)} " +
					"with the assembly path and type name of an IAuthenticator implementation.");

			foreach (var authenticator in client.Authenticators)
				configuration.Authenticators.Add(new AuthenticatorElement
				{
					Name = authenticator.Name,
					Dll = authenticator.Dll,
					Class = authenticator.Class
				});

			var listener = new TDSListener(_service, configuration, certificate);
			if (listener.LocalEndPoint == null)
				throw new InvalidOperationException(
					$"The listener for target '{target.Name}' did not start; see the log for the reason.");

			Log.Information("Forwarding {TargetName} on {LocalEndPoint} to {ForwardToHost}:{ForwardToPort} ({ServerEncryption} server encryption)",
				target.Name, listener.LocalEndPoint, target.ForwardToHost, target.ForwardToPort, target.ServerEncryption);
			return listener;
		}

		/// <summary>The endpoint a listener bound to, keyed by target name; useful when the port is 0.</summary>
		public IReadOnlyDictionary<string, IPEndPoint> GetBoundEndPoints()
		{
			var result = new Dictionary<string, IPEndPoint>(StringComparer.OrdinalIgnoreCase);
			foreach (var listener in _listeners)
			{
				var endPoint = listener.LocalEndPoint;
				if (endPoint != null)
					result[listener.Name] = endPoint;
			}

			return result;
		}

		public void Stop()
		{
			if (_stopped)
				return;
			_stopped = true;

			foreach (var listener in _listeners)
				listener.Dispose();
			_listeners.Clear();

			_service.Stop();

			foreach (var certificate in _certificates)
				certificate.Dispose();
			_certificates.Clear();
		}

		public void Dispose() => Stop();
	}
}
