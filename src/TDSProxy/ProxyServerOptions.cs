using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using TDSProxy.Configuration;

namespace TDSProxy
{
	/// <summary>
	/// Everything the default server needs to run, in a shape that binds cleanly from
	/// <c>appsettings.json</c> or any other <c>IConfiguration</c> source.
	/// </summary>
	public sealed class ProxyServerOptions
	{
		/// <summary>Settings shared by every listener: bind address, port and the client-leg certificate.</summary>
		public ClientConnectionOptions ClientConnection { get; set; } = new ClientConnectionOptions();

		/// <summary>One entry per SQL Server that clients should be able to reach through the proxy.</summary>
		public List<ProxyTargetOptions> Targets { get; set; } = new List<ProxyTargetOptions>();
	}

	/// <summary>
	/// How clients connect to the proxy, and how the proxy protects that leg. One set of values applies
	/// to every target: clients still address a single endpoint per target, as they do with a plain
	/// SQL Server listener.
	/// </summary>
	public sealed class ClientConnectionOptions
	{
		/// <summary>Address to bind on. <c>null</c> or <c>0.0.0.0</c> means every interface.</summary>
		public IPAddress? BindToAddress { get; set; }

		/// <summary>Port to listen on. Use 0 in tests to let the OS pick a free port.</summary>
		public ushort ListenOnPort { get; set; } = 1433;

		/// <summary>PEM or PFX file holding the certificate presented to clients.</summary>
		public string? CertificatePath { get; set; }

		/// <summary>Password for a PFX <see cref="CertificatePath"/>; ignored for PEM files.</summary>
		public string? CertificatePassword { get; set; }

		/// <summary>When true, only TDS 8.0 strict clients (TLS first, <c>tds/8.0</c> ALPN) are accepted.</summary>
		public bool RequireClientTds8 { get; set; }

		/// <summary>
		/// When true, clients may connect without encryption. Unencrypted logins are still refused; this
		/// exists so that a client can negotiate encryption and then have it switched off.
		/// </summary>
		public bool AllowUnencryptedConnections { get; set; }

		/// <summary>Dotted paths to authenticator assemblies; defaults to the bundled sample authenticator.</summary>
		public List<AuthenticatorOptions> Authenticators { get; set; } = new List<AuthenticatorOptions>();
	}

	/// <summary>A SQL Server that clients reach through the proxy.</summary>
	public sealed class ProxyTargetOptions
	{
		/// <summary>Name used in log lines and as the listener identity.</summary>
		public string Name { get; set; } = "default";

		/// <summary>Host name or address of the SQL Server to forward to.</summary>
		public string ForwardToHost { get; set; } = "127.0.0.1";

		/// <summary>Port of the SQL Server to forward to.</summary>
		public ushort ForwardToPort { get; set; } = 1433;

		/// <summary><c>optional</c>, <c>mandatory</c> or <c>strict</c>.</summary>
		public ServerEncryptionMode ServerEncryption { get; set; } = ServerEncryptionMode.Optional;

		/// <summary>When true, any server certificate is accepted; intended for self-signed servers only.</summary>
		public bool ServerTrustCertificate { get; set; }

		/// <summary>Name to validate against the server certificate; defaults to <see cref="ForwardToHost"/>.</summary>
		public string? ServerHostNameInCertificate { get; set; }

		/// <summary>
		/// Overrides the shared <see cref="ClientConnectionOptions.ListenOnPort"/> for this target, so
		/// several SQL Servers can be proxied on one host from a single process.
		/// </summary>
		public ushort? ListenOnPort { get; set; }
	}

	/// <summary>Identifies an authenticator assembly and the exported type to instantiate.</summary>
	public sealed class AuthenticatorOptions
	{
		public string Name { get; set; } = "default";

		/// <summary>Path to the assembly holding the authenticator.</summary>
		public string Dll { get; set; } = string.Empty;

		/// <summary>Type name of the <c>IAuthenticator</c> implementation.</summary>
		public string Class { get; set; } = string.Empty;
	}

	/// <summary>Loads the client-leg certificate described by <see cref="ClientConnectionOptions"/>.</summary>
	public static class ProxyCertificateLoader
	{
		public const string DefaultPassword = "";

		/// <summary>
		/// Reads a PEM (certificate plus private key) or PKCS#12 file into a certificate with its
		/// private key, which is what <see cref="System.Net.Security.SslStream"/> needs to serve TLS.
		/// </summary>
		public static X509Certificate2 Load(ClientConnectionOptions options)
		{
			if (options == null)
				throw new ArgumentNullException(nameof(options));
			if (string.IsNullOrWhiteSpace(options.CertificatePath))
				throw new InvalidOperationException(
					"ClientConnection:CertificatePath is required; clients cannot be served without a certificate.");

			return X509CertificateLoader.LoadPkcs12FromFile(options.CertificatePath,
				options.CertificatePassword ?? DefaultPassword, X509KeyStorageFlags.Exportable);
		}
	}
}
