using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Configurations;
using log4net;
using log4net.Appender;
using log4net.Config;
using log4net.Core;
using log4net.Layout;
using log4net.Repository.Hierarchy;
using Microsoft.Data.SqlClient;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SampleAuthenticator;
using Testcontainers.MsSql;
using TDSProxy;
using TDSProxy.Configuration;

namespace TDSProxyTests
{
	/// <summary>
	/// End-to-end tests that run a real SQL Server 2025 in a container and connect through
	/// <see cref="TDSListener"/>. Two resources are shared by every test in the class: the SQL Server
	/// container and a self-signed certificate for the client leg. They are created once in
	/// <see cref="ClassInitialize"/> and disposed in <see cref="ClassCleanup"/>.
	/// </summary>
	[TestClass]
	public class SqlServer2025IntegrationTests
	{
		private const string SqlServerPassword = "TdsProxy!2025Strong";
		private const string SqlServerLogin = "tdsproxy_test";
		private const string SqlServerLoginPassword = "TdsProxy!2025Test";
		private const string SqlServerImage = "mcr.microsoft.com/mssql/server:2025-CU11-ubuntu-24.04";

		private static MsSqlContainer _sqlServer;
		private static X509Certificate2 _proxyCertificate;

		[ClassInitialize]
		public static async Task ClassInitialize(TestContext testContext)
		{
			var logConfig = new FileInfo(Path.Combine(AppContext.BaseDirectory, "log4net.config"));
			if (logConfig.Exists)
				XmlConfigurator.Configure(logConfig);

			_proxyCertificate = CreateProxyCertificate();

			// SQL Server 2025 enables TDS 8.0 strict when a certificate is configured before the
			// server starts. Testcontainers copies the certificate, key and mssql.conf into
			// /var/opt/mssql before the SQL Server entrypoint launches the engine.
#pragma warning disable CS0618 // Testcontainers 4.17 suggests a resource-mapping overload it does not ship yet.
			_sqlServer = new MsSqlBuilder(SqlServerImage)
				.WithPassword(SqlServerPassword)
				.WithPortBinding(MsSqlBuilder.MsSqlPort, true)
				.WithResourceMapping(CreateCertificatePem(), "/var/opt/mssql/certs/server.crt", 10001, 10001, UnixFileModes.UserRead | UnixFileModes.GroupRead | UnixFileModes.OtherRead)
				.WithResourceMapping(CreatePrivateKeyPem(), "/var/opt/mssql/certs/server.key", 10001, 10001, UnixFileModes.UserRead | UnixFileModes.GroupRead)
				.WithResourceMapping(CreateMsSqlConf(), "/var/opt/mssql/mssql.conf", 10001, 10001, UnixFileModes.UserRead | UnixFileModes.UserWrite)
				.Build();
#pragma warning restore CS0618

			await _sqlServer.StartAsync();

			// The proxy deliberately refuses 'sa' logins before it invokes an authenticator, so the
			// tests need a dedicated SQL login.
			await _sqlServer.ExecScriptAsync($"IF NOT EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'{SqlServerLogin}') CREATE LOGIN [{SqlServerLogin}] WITH PASSWORD = '{SqlServerLoginPassword}', CHECK_POLICY = OFF;");
		}

		[ClassCleanup]
		public static async Task ClassCleanup()
		{
			if (_sqlServer != null)
				await _sqlServer.DisposeAsync();

			_proxyCertificate?.Dispose();
		}

		[TestMethod]
		public async Task TestStrictClientThroughStrictServerLeg()
		{
			await AssertLoginAsync(ServerEncryptionMode.Strict, SqlConnectionEncryptOption.Strict);
		}

		[TestMethod]
		public async Task TestStrictClientThroughPlaintextServerLeg()
		{
			await AssertLoginAsync(ServerEncryptionMode.Optional, SqlConnectionEncryptOption.Strict);
		}

		[TestMethod]
		public async Task TestTds7ClientThroughMandatoryServerLeg()
		{
			await AssertLoginAsync(ServerEncryptionMode.Mandatory, SqlConnectionEncryptOption.Mandatory);
		}

		private static async Task AssertLoginAsync(ServerEncryptionMode serverEncryption, SqlConnectionEncryptOption clientEncryption)
		{
			var configuration = new ListenerElement
			{
				Name = "integration",
				ListenOnPort = 0,
				ForwardToHost = "127.0.0.1",
				ForwardToPort = _sqlServer.GetMappedPublicPort(MsSqlBuilder.MsSqlPort),
				SslCertStoreName = StoreName.My,
				SslCertStoreLocation = StoreLocation.CurrentUser,
				SslCertSubjectThumbprint = _proxyCertificate.Thumbprint,
				ServerEncryptionName = serverEncryption.ToString().ToLowerInvariant(),
				ServerTrustCertificate = true
			};
			configuration.Authenticators.Add(new AuthenticatorElement
			{
				Name = "integration",
				Dll = typeof(SampleAuthenticator.SampleAuthenticator).Assembly.Location,
				Class = typeof(SampleAuthenticator.SampleAuthenticator).FullName
			});

			using var capture = new LogCapture();
			using var service = new TDSProxyService();
			using var listener = new TDSListener(service, configuration, _proxyCertificate);
			Assert.IsNotNull(listener.LocalEndPoint, "The proxy listener did not start; see the test output for the logged error.");

			// Strict clients always validate the certificate, ignoring TrustServerCertificate, so
			// pin the proxy certificate for that case instead. ServerCertificate is honoured by the
			// other encryption modes too, which keeps the three tests equivalent.
			var certificatePath = Path.Combine(Path.GetTempPath(), "tdsproxy-" + Guid.NewGuid().ToString("N") + ".cer");
			File.WriteAllBytes(certificatePath, _proxyCertificate.RawData);
			try
			{
				var connectionString = new SqlConnectionStringBuilder
				{
					DataSource = $"{IPAddress.Loopback},{listener.LocalEndPoint.Port}",
					UserID = SqlServerLogin,
					Password = SqlServerLoginPassword,
					InitialCatalog = "master",
					Encrypt = clientEncryption,
					ServerCertificate = certificatePath,
					ConnectTimeout = 60
				}.ConnectionString;

				await using var connection = new SqlConnection(connectionString);
				await connection.OpenAsync();
				await using var command = new SqlCommand("SELECT CONCAT('ok:', DB_NAME())", connection);
				Assert.AreEqual("ok:master", await command.ExecuteScalarAsync());

				AssertServerLegMode(capture.Messages, serverEncryption);
			}
			finally
			{
				File.Delete(certificatePath);
			}
		}

		private static void AssertServerLegMode(IReadOnlyList<string> messages, ServerEncryptionMode mode)
		{
			var strict = messages.Any(message => message.Contains("Established TDS 8.0 strict TLS session with server"));
			var tds7 = messages.Any(message => message.Contains("Established TDS 7.x TLS session with server"));

			switch (mode)
			{
				case ServerEncryptionMode.Strict:
					Assert.IsTrue(strict, "Expected a TDS 8.0 strict TLS session with the server leg.");
					break;
				case ServerEncryptionMode.Mandatory:
					Assert.IsTrue(tds7, "Expected a TDS 7.x TLS session with the server leg.");
					break;
				default:
					Assert.IsFalse(strict || tds7, "The optional server leg must not negotiate TLS.");
					break;
			}
		}

		private static X509Certificate2 CreateProxyCertificate()
		{
			using var key = RSA.Create(2048);
			var request = new CertificateRequest("CN=tdsproxy.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
			request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
			request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
			request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection {new Oid("1.3.6.1.5.5.7.3.1")}, false));
			request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

			var now = DateTimeOffset.UtcNow;
			using var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(2));
			// Reload through PKCS#12 so the private key is owned by the certificate rather than the
			// RSA instance that created it. EphemeralKeySet is not supported on macOS.
			return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null,
				X509KeyStorageFlags.Exportable);
		}

		private static byte[] CreateMsSqlConf() =>
			System.Text.Encoding.ASCII.GetBytes(
				"[network]\n" +
				"forceencryption = 0\n" +
				"tlscert = /var/opt/mssql/certs/server.crt\n" +
				"tlskey = /var/opt/mssql/certs/server.key\n");

		private static byte[] CreateCertificatePem() =>
			System.Text.Encoding.ASCII.GetBytes(
				new string(PemEncoding.Write("CERTIFICATE", _proxyCertificate.RawData)) + "\n");

		private static byte[] CreatePrivateKeyPem()
		{
			using var key = _proxyCertificate.GetRSAPrivateKey();
			return System.Text.Encoding.ASCII.GetBytes(new string(PemEncoding.WriteString("PRIVATE KEY", key.ExportPkcs8PrivateKey())) + "\n");
		}

		/// <summary>Captures log4net messages for the duration of one test connection.</summary>
		private sealed class LogCapture : IDisposable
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
