using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.ComponentModel.Composition;
using System.ComponentModel.Composition.Hosting;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TDSProxy.Authentication;
using TDSProxy.Configuration;

namespace TDSProxy
{
	class TDSListener : IDisposable
	{
		#region Log4Net
		static readonly log4net.ILog log = log4net.LogManager.GetLogger(System.Reflection.MethodBase.GetCurrentMethod().DeclaringType);
		#endregion

		readonly TDSProxyService _service;
		readonly TcpListener _tcpListener;
		readonly CompositionContainer _mefContainer;
		volatile bool _stopped;

		internal readonly X509Certificate Certificate;

		public TDSListener(TDSProxyService service, ListenerElement configuration)
			: this(service, configuration, null)
		{
		}

		/// <summary>
		/// Creates a listener that uses the supplied certificate instead of looking one up in a
		/// certificate store. Intended for tests and for hosts that already own the certificate.
		/// </summary>
		internal TDSListener(TDSProxyService service, ListenerElement configuration, X509Certificate2 certificate)
		{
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
				log.ErrorFormat("Unable to resolve forwardToHost=\"{0}\" for listener {1}", configuration.ForwardToHost, configuration.Name);
				log.Error("DNS resolution failed", e);
				_stopped = true;
				return;
			}
			if (0 == insideAddresses.Length)
			{
				log.ErrorFormat("Unable to resolve forwardToHost=\"{0}\" for listener {1}", configuration.ForwardToHost, configuration.Name);
				_stopped = true;
				return;
			}
			ForwardTo = new IPEndPoint(insideAddresses.First(), configuration.ForwardToPort);

			_service = service;

			var bindToEP = new IPEndPoint(configuration.BindToAddress ?? IPAddress.Any, configuration.ListenOnPort);

			try
			{
				var catalog = new AggregateCatalog(from AuthenticatorElement a in configuration.Authenticators
				                                   select new AssemblyCatalog(a.Dll));
				_mefContainer = new CompositionContainer(catalog);

                _authenticators = _mefContainer.GetExports<IAuthenticator>().ToArray();
                if (!_authenticators.Any())
                {
                    throw new InvalidOperationException("No authenticators");
                }
			}
			catch (CompositionException ce)
			{
				log.Error(
					"Failed to find an authenticator. Composition errors:\r\n\t" +
					string.Join("\r\n\t", ce.Errors.Select(err => "Element: " + err.Element.DisplayName + ", Error: " + err.Description)),
					ce);
				Dispose();
				return;
			}
			catch (Exception e)
			{
				log.Error("Failed to find an authenticator", e);
				Dispose();
				return;
			}

			if (certificate != null)
			{
				Certificate = certificate;
			}
			else
			{
				try
				{
					Certificate = LoadCertificate(configuration);
				}
				catch (Exception e)
				{
					log.Error("Failed to load SSL certificate", e);
					Dispose();
					return;
				}

				if (Certificate == null)
				{
					Dispose();
					return;
				}
			}

			_tcpListener = new TcpListener(bindToEP);
			_tcpListener.Start();
			LocalEndPoint = (IPEndPoint)_tcpListener.LocalEndpoint;
			_tcpListener.BeginAcceptTcpClient(AcceptConnection, _tcpListener);

			_service.AddListener(this);

			log.InfoFormat(
				"Listening on {0} and forwarding to {1} (SSL cert DN {2}; expires {5} serial {3}; authenticators {4})",
				bindToEP,
				ForwardTo,
				Certificate.Subject,
				Certificate.GetSerialNumberString(),
				string.Join(", ", from a in Authenticators select a.GetType().FullName),
				Certificate.GetExpirationDateString());
		}

		//public IAuthenticator Authenticator { get; private set; }
		private Lazy<IAuthenticator>[] _authenticators;

		public IEnumerable<Lazy<IAuthenticator>> Authenticators =>
			!_stopped
				? (Lazy<IAuthenticator>[])_authenticators.Clone()
				: throw new ObjectDisposedException(nameof(TDSListener));

		// ReSharper disable once MemberCanBePrivate.Global
		public IPEndPoint ForwardTo { get; }

		/// <summary>The endpoint the listener actually bound to; useful when the configured port is 0.</summary>
		internal IPEndPoint LocalEndPoint { get; }

		/// <summary>The host name the listener was configured with, before DNS resolution.</summary>
		internal string ForwardToHost { get; }

		/// <summary>How the server leg is protected (see <see cref="Configuration.ServerEncryptionMode"/>).</summary>
		internal Configuration.ServerEncryptionMode ServerEncryption { get; }

		/// <summary>When true, the client leg only accepts TDS 8.0 strict clients.</summary>
		internal bool RequireClientTds8 { get; }

		/// <summary>When true, any server certificate is accepted; intended for self-signed servers only.</summary>
		internal bool ServerTrustCertificate { get; }

		/// <summary>Overrides the name to validate on the server certificate; defaults to <see cref="ForwardToHost"/>.</summary>
		internal string ServerHostNameInCertificate { get; }

		private void AcceptConnection(IAsyncResult result)
		{
			if (_stopped)
				return;

			try
			{
				// Get connection
				TcpClient readClient = ((TcpListener)result.AsyncState).EndAcceptTcpClient(result);

				//Log as Info so we have the open (and the close elsewhere)
				log.InfoFormat("Accepted connection from {0} on {1}, will forward to {2}", readClient.Client.RemoteEndPoint, readClient.Client.LocalEndPoint, ForwardTo);

				// Handle stop requested
				if (_service?.StopRequested == true)
				{
					log.Info("Service was ending, closing connection and returning.");
					readClient.Close();
					return;
				}

				// Process this connection
				// ReSharper disable once ObjectCreationAsStatement -- constructed object registers itself
				new TDSConnection(_service, this, readClient, ForwardTo);
			}
			catch (ObjectDisposedException)
			{
				// We're shutting down, ignore.
			}
			catch (Exception e)
			{
				if (!_stopped)
					log.Fatal("Error in AcceptConnection.", e);
			}

			// Listen for next connection -- Do this here so we accept new connections even if this attempt to accept failed.
			if (_stopped)
				return;

			try
			{
				_tcpListener.BeginAcceptTcpClient(AcceptConnection, _tcpListener);
			}
			catch (ObjectDisposedException) { /* We're shutting down, ignore */ }
			catch (InvalidOperationException) { /* The listener has already been stopped. */ }
		}

		private static X509Certificate2 LoadCertificate(ListenerElement configuration)
		{
			log.DebugFormat("Opening SSL certificate store {0}.{1}", configuration.SslCertStoreLocation, configuration.SslCertStoreName);
			using var store = new X509Store(configuration.SslCertStoreName, configuration.SslCertStoreLocation);
			store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
			var matching = store.Certificates.Find(X509FindType.FindByThumbprint, configuration.SslCertSubjectThumbprint, false);
			if (0 == matching.Count)
			{
				log.ErrorFormat(
					"Failed to find SSL certification with thumbprint '{0}' in location {1}, store {2}.",
					configuration.SslCertSubjectThumbprint,
					configuration.SslCertStoreLocation,
					configuration.SslCertStoreName);
				return null;
			}

			return matching[0];
		}

		public void Dispose()
		{
			if (!_stopped)
			{
				_stopped = true;
				_service?.RemoveListener(this);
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
