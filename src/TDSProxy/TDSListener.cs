using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.ComponentModel.Composition;
using System.ComponentModel.Composition.Hosting;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Serilog;
using TDSProxy.Authentication;
using TDSProxy.Configuration;

namespace TDSProxy
{
	/// <summary>
	/// Accepts client connections for one target and hands each to a <see cref="TDSConnection"/>. Public
	/// so a host application (such as the bundled <c>TDSProxy.Server</c>) can build listeners from its own
	/// configuration instead of the <c>tdsProxy</c> section of an application configuration file.
	/// </summary>
	public class TDSListener : IDisposable
	{
		static readonly ILogger log = Log.ForContext<TDSListener>();

		readonly TDSProxyService _service;
		readonly TcpListener? _tcpListener;
		readonly CompositionContainer? _mefContainer;
		volatile bool _stopped;

		// Null when construction bailed out early; every such path also sets _stopped, so the public
		// surface either throws ObjectDisposedException or reports a null endpoint instead of using it.
		internal readonly X509Certificate? Certificate;

		/// <summary>The configured name of the target this listener forwards to.</summary>
		public string Name { get; }

		public TDSListener(TDSProxyService service, ListenerElement configuration)
			: this(service, configuration, null)
		{
		}

		/// <summary>
		/// Creates a listener that uses the supplied certificate instead of looking one up in a
		/// certificate store. Intended for tests and for hosts that already own the certificate.
		/// </summary>
		internal TDSListener(TDSProxyService service, ListenerElement configuration, X509Certificate2? certificate)
		{
			_service = service;
			Name = configuration.Name;
			ForwardToHost = configuration.ForwardToHost;
			ServerEncryption = configuration.ServerEncryption;
			ServerTrustCertificate = configuration.ServerTrustCertificate;
			ServerHostNameInCertificate = configuration.ServerHostNameInCertificate;
			RequireClientTds8 = configuration.RequireClientTds8;

			IPAddress[] insideAddresses;
			try
			{
				insideAddresses = Dns.GetHostAddresses(configuration.ForwardToHost);
			}
			catch (Exception e)
			{
				// NOTE: an unresolvable forwardToHost used to escape this constructor and take the whole
				// process down; log it and skip just this listener, like every other failure below.
				log.Error("Unable to resolve forwardToHost=\"{ForwardToHost}\" for listener {Name}", configuration.ForwardToHost, configuration.Name);
				log.Error(e, "DNS resolution failed");
				_stopped = true;
				return;
			}
			if (0 == insideAddresses.Length)
			{
				log.Error("Unable to resolve forwardToHost=\"{ForwardToHost}\" for listener {Name}", configuration.ForwardToHost, configuration.Name);
				_stopped = true;
				return;
			}
			ForwardTo = new IPEndPoint(insideAddresses.First(), configuration.ForwardToPort);

			var bindToEP = new IPEndPoint(configuration.BindToAddress ?? IPAddress.Any, configuration.ListenOnPort);

			try
			{
				var catalog = new AggregateCatalog(from AuthenticatorElement a in configuration.Authenticators
                                   				                                   select new AssemblyCatalog(a.Dll));
				var container = new CompositionContainer(catalog);
				_mefContainer = container;

				_authenticators = container.GetExports<IAuthenticator>().ToArray();
				if (!_authenticators.Any())
				{
					throw new InvalidOperationException("No authenticators");
				}
			}
			catch (CompositionException ce)
			{
				log.Error(ce, "Failed to find an authenticator. Composition errors:\r\n\t" +
 				string.Join("\r\n\t", ce.Errors.Select(err => "Element: " + err.Element?.DisplayName + ", Error: " + err.Description)));
				Dispose();
				return;
			}
			catch (Exception e)
			{
				log.Error(e, "Failed to find an authenticator");
				Dispose();
				return;
			}

			X509Certificate2? loadedCertificate = certificate;
			if (null == loadedCertificate)
			{
				try
				{
					loadedCertificate = LoadCertificate(configuration);
				}
				catch (Exception e)
				{
					log.Error(e, "Failed to load SSL certificate");
					Dispose();
					return;
				}

				if (null == loadedCertificate)
				{
					Dispose();
					return;
				}
			}
			Certificate = loadedCertificate;

			var tcpListener = new TcpListener(bindToEP);
			_tcpListener = tcpListener;
			tcpListener.Start();
			LocalEndPoint = (IPEndPoint)tcpListener.LocalEndpoint;
			tcpListener.BeginAcceptTcpClient(AcceptConnection, tcpListener);

			_service.AddListener(this);

			log.Information("Listening on {BindToEP} and forwarding to {ForwardTo} (SSL cert DN {Subject}; expires {Expires}; serial {Serial}; authenticators {Authenticators})",
				bindToEP, ForwardTo, loadedCertificate.Subject, loadedCertificate.GetExpirationDateString(),
				loadedCertificate.GetSerialNumberString(), string.Join(", ", from a in Authenticators select a.GetType().FullName));
		}

		//public IAuthenticator Authenticator { get; private set; }
		private Lazy<IAuthenticator>[]? _authenticators;

		public IEnumerable<Lazy<IAuthenticator>> Authenticators =>
			!_stopped
				? (Lazy<IAuthenticator>[])_authenticators!.Clone()
				: throw new ObjectDisposedException(nameof(TDSListener));

		// ReSharper disable once MemberCanBePrivate.Global
		// Null only when construction bailed out before DNS resolution, in which case _stopped is set
		// and no connection is ever accepted.
		public IPEndPoint? ForwardTo { get; }

		/// <summary>The endpoint the listener actually bound to; useful when the configured port is 0.</summary>
		public IPEndPoint? LocalEndPoint { get; }

		/// <summary>The host name the listener was configured with, before DNS resolution.</summary>
		internal string ForwardToHost { get; }

		/// <summary>How the server leg is protected (see <see cref="Configuration.ServerEncryptionMode"/>).</summary>
		internal Configuration.ServerEncryptionMode ServerEncryption { get; }

		/// <summary>When true, the client leg only accepts TDS 8.0 strict clients.</summary>
		internal bool RequireClientTds8 { get; }

		/// <summary>When true, any server certificate is accepted; intended for self-signed servers only.</summary>
		internal bool ServerTrustCertificate { get; }

		/// <summary>Overrides the name to validate on the server certificate; defaults to <see cref="ForwardToHost"/>.</summary>
		internal string? ServerHostNameInCertificate { get; }

		private void AcceptConnection(IAsyncResult result)
		{
			if (_stopped)
				return;

			try
			{
				// Get connection
				var listener = (TcpListener?)result.AsyncState ?? _tcpListener;
				if (null == listener)
					return;

				var readClient = listener.EndAcceptTcpClient(result);

				//Log as Info so we have the open (and the close elsewhere)
				log.Information("Accepted connection from {RemoteEndPoint} on {LocalEndPoint}, will forward to {ForwardTo}", readClient.Client.RemoteEndPoint, readClient.Client.LocalEndPoint, ForwardTo);

				// Handle stop requested
				if (_service.StopRequested)
				{
					log.Information("Service was ending, closing connection and returning.");
					readClient.Close();
					return;
				}

				// Process this connection
				var forwardTo = ForwardTo;
				if (null == forwardTo)
				{
					readClient.Close();
					return;
				}

				// ReSharper disable once ObjectCreationAsStatement -- constructed object registers itself
				new TDSConnection(_service, this, readClient, forwardTo);
			}
			catch (ObjectDisposedException)
			{
				// We're shutting down, ignore.
			}
			catch (Exception e)
			{
				if (!_stopped)
					log.Fatal(e, "Error in AcceptConnection.");
			}

			// Listen for next connection -- Do this here so we accept new connections even if this attempt to accept failed.
			if (_stopped)
				return;

			try
			{
				_tcpListener?.BeginAcceptTcpClient(AcceptConnection, _tcpListener);
			}
			catch (ObjectDisposedException) { /* We're shutting down, ignore */ }
			catch (InvalidOperationException) { /* The listener has already been stopped. */ }
		}

		private static X509Certificate2? LoadCertificate(ListenerElement configuration)
		{
			log.Debug("Opening SSL certificate store {SslCertStoreLocation}.{SslCertStoreName}", configuration.SslCertStoreLocation, configuration.SslCertStoreName);
			using var store = new X509Store(configuration.SslCertStoreName, configuration.SslCertStoreLocation);
			store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
			var matching = store.Certificates.Find(X509FindType.FindByThumbprint, configuration.SslCertSubjectThumbprint, false);
			if (0 == matching.Count)
			{
				log.Error("Failed to find SSL certification with thumbprint '{SslCertSubjectThumbprint}' in location {SslCertStoreLocation}, store {SslCertStoreName}.", configuration.SslCertSubjectThumbprint, configuration.SslCertStoreLocation, configuration.SslCertStoreName);
				return null;
			}

			return matching[0];
		}

		public void Dispose()
		{
			if (!_stopped)
			{
				_stopped = true;
				_service.RemoveListener(this);
				_tcpListener?.Stop();
				if (null != _mefContainer)
				{
					if (null != _authenticators)
						_mefContainer.ReleaseExports(_authenticators);
					_mefContainer.Dispose();
				}
				_authenticators = null;
			}
		}
	}
}
