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
using Microsoft.Data.SqlClient;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SampleAuthenticator;
using Testcontainers.MsSql;
using TDSProxy;
using TDSProxy.Configuration;

namespace TDSProxyTests
{
	/// <summary>
	/// Runs a real SQL Server container with a certificate and a non-<c>sa</c> login, and connects
	/// through a real <see cref="TDSListener"/>. Shared by the per-version integration test classes.
	/// The container and certificate are created by <see cref="StartAsync"/> and disposed by
	/// <see cref="DisposeAsync"/>.
	/// </summary>
	internal sealed class SqlServerIntegrationHarness : IAsyncDisposable
	{
		public const string LoginName = "tdsproxy_test";
		public const string LoginPassword = "TdsProxy!2025Test";
		private const string Password = "TdsProxy!2025Strong";

		private readonly string _name;
		private readonly MsSqlContainer _sqlServer;
		private readonly X509Certificate2 _proxyCertificate;

		private SqlServerIntegrationHarness(string name, MsSqlContainer sqlServer, X509Certificate2 proxyCertificate)
		{
			_name = name;
			_sqlServer = sqlServer;
			_proxyCertificate = proxyCertificate;
		}

		public static async Task<SqlServerIntegrationHarness> StartAsync(string name, string image, bool forceEncryption = false)
		{
			var certificate = TestCertificate.CreateServerCertificate();
			MsSqlContainer? sqlServer = null;
			try
			{
				// SQL Server enables TLS as soon as a certificate is configured before the server
				// starts. Testcontainers copies the certificate, key and mssql.conf into
				// /var/opt/mssql before the SQL Server entrypoint launches the engine.
#pragma warning disable CS0618 // Testcontainers 4.17 suggests a resource-mapping overload it does not ship yet.
				sqlServer = new MsSqlBuilder(image)
					.WithPassword(Password)
					.WithPortBinding(MsSqlBuilder.MsSqlPort, true)
					// Lets sqlcmd inside the container reach a proxy listener running on the test host.
					.WithExtraHost("host.docker.internal", "host-gateway")
					.WithResourceMapping(CreateCertificatePem(certificate), "/var/opt/mssql/certs/server.crt", 10001, 10001, UnixFileModes.UserRead | UnixFileModes.GroupRead | UnixFileModes.OtherRead)
					.WithResourceMapping(CreatePrivateKeyPem(certificate), "/var/opt/mssql/certs/server.key", 10001, 10001, UnixFileModes.UserRead | UnixFileModes.GroupRead)
					.WithResourceMapping(CreateMsSqlConf(forceEncryption), "/var/opt/mssql/mssql.conf", 10001, 10001, UnixFileModes.UserRead | UnixFileModes.UserWrite)
					.Build();
#pragma warning restore CS0618

				await sqlServer.StartAsync();

				// ODBC Driver 18 ignores TrustServerCertificate in strict mode and validates the proxy's
				// client-leg certificate against the container's trust store. Add that certificate to the
				// default OpenSSL bundle so sqlcmd -N s can reach the listener on the test host.
				await TrustProxyCertificateAsync(sqlServer, certificate);

				// The proxy deliberately refuses 'sa' logins before it invokes an authenticator, so the
				// tests need a dedicated SQL login.
				await sqlServer.ExecScriptAsync($"IF NOT EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'{LoginName}') CREATE LOGIN [{LoginName}] WITH PASSWORD = '{LoginPassword}', CHECK_POLICY = OFF;");
			}
			catch
			{
				if (sqlServer != null)
					await sqlServer.DisposeAsync();
				certificate.Dispose();
				throw;
			}

			return new SqlServerIntegrationHarness(name,
				sqlServer ?? throw new InvalidOperationException("The SQL Server container was not created."),
				certificate);
		}

		/// <summary>
		/// Opens one connection through a fresh <see cref="TDSListener"/>, checks a simple query and asserts
		/// that the server leg took the TLS path implied by <paramref name="serverEncryption"/>.
		/// </summary>
		public async Task AssertLoginAsync(ServerEncryptionMode serverEncryption, SqlConnectionEncryptOption clientEncryption,
		                                   bool multipleActiveResultSets = false, bool requireClientTds8 = false)
		{
			using var capture = new LogCapture();
			using var service = new TDSProxyService();
			using var listener = CreateListener(service, serverEncryption, requireClientTds8);

			// Strict clients always validate the certificate, ignoring TrustServerCertificate, so
			// pin the proxy certificate for that case instead. ServerCertificate is honoured by the
			// other encryption modes too, which keeps the tests equivalent.
			var certificatePath = Path.Combine(Path.GetTempPath(), "tdsproxy-" + Guid.NewGuid().ToString("N") + ".cer");
			File.WriteAllBytes(certificatePath, _proxyCertificate.RawData);
			try
			{
				var connectionString = new SqlConnectionStringBuilder
				{
					DataSource = $"{IPAddress.Loopback},{GetLocalEndPoint(listener).Port}",
					UserID = LoginName,
					Password = LoginPassword,
					InitialCatalog = "master",
					Encrypt = clientEncryption,
					ServerCertificate = certificatePath,
					MultipleActiveResultSets = multipleActiveResultSets,
					ConnectTimeout = 60
				}.ConnectionString;

				await using var connection = new SqlConnection(connectionString);
				await connection.OpenAsync();
				await using var command = new SqlCommand("SELECT CONCAT('ok:', DB_NAME())", connection);
				Assert.AreEqual("ok:master", await command.ExecuteScalarAsync());

				if (multipleActiveResultSets)
					await AssertMultipleActiveReadersAsync(connection);

				AssertServerLegMode(capture.Messages, serverEncryption);
			}
			finally
			{
				File.Delete(certificatePath);
			}
		}

		/// <summary>
		/// Logs in with the <c>sqlcmd</c> utility bundled in the SQL Server container, which uses Microsoft
		/// ODBC Driver 18.7. For TDS 7.x that driver has its own tunnelled TLS behaviour: it sends the
		/// ClientHello inside PRELOGIN packets but the Finished message and later records as raw TLS, so
		/// this covers a second implementation of the 7.x handshake besides Microsoft.Data.SqlClient. With
		/// <c>-N s</c> it speaks TDS 8.0 strict and validates the proxy's certificate, ignoring
		/// <c>TrustServerCertificate</c>.
		/// </summary>
		/// <param name="serverEncryption">How the proxy should protect its connection to SQL Server.</param>
		/// <param name="encryptionOption">The sqlcmd <c>-N</c> value: <c>o</c>, <c>m</c> or <c>s</c>.</param>
		public async Task AssertOdbcLoginAsync(ServerEncryptionMode serverEncryption, string encryptionOption)
		{
			using var capture = new LogCapture();
			using var service = new TDSProxyService();
			using var listener = CreateListener(service, serverEncryption, false);
			var sqlCmd = await _sqlServer.GetSqlCmdFilePathAsync();

			var arguments = new List<string>
			{
				sqlCmd,
				"-S", $"host.docker.internal,{GetLocalEndPoint(listener).Port}",
				"-U", LoginName,
				"-P", LoginPassword
			};
			// Strict mode ignores -C and always validates the certificate; the container trusts the proxy
			// certificate through the CA bundle installed by StartAsync, which is the stricter path.
			if (encryptionOption != "s")
				arguments.Add("-C");
			arguments.AddRange(new[]
			{
				"-N", encryptionOption,
				"-d", "master",
				"-b",
				"-h", "-1",
				"-W",
				"-Q", "SET NOCOUNT ON; SELECT CONCAT('ok:', DB_NAME())"
			});

			var result = await _sqlServer.ExecAsync(arguments);

			Assert.AreEqual(0L, result.ExitCode, $"sqlcmd failed: {result.Stderr}{result.Stdout}");
			StringAssert.Contains(result.Stdout, "ok:master");
			if (encryptionOption == "s")
				Assert.IsTrue(
					capture.Messages.Any(message => message.Contains("opened with a TLS ClientHello; using TDS 8.0 strict handshake")),
					"Expected the proxy to take its TDS 8.0 strict path for the client leg.");
			AssertServerLegMode(capture.Messages, serverEncryption);
		}

		private TDSListener CreateListener(TDSProxyService service, ServerEncryptionMode serverEncryption,
		                                   bool requireClientTds8)
		{
			var configuration = new ListenerElement
			{
				Name = _name,
				ListenOnPort = 0,
				ForwardToHost = "127.0.0.1",
				ForwardToPort = _sqlServer.GetMappedPublicPort(MsSqlBuilder.MsSqlPort),
				SslCertStoreName = StoreName.My,
				SslCertStoreLocation = StoreLocation.CurrentUser,
				SslCertSubjectThumbprint = _proxyCertificate.Thumbprint,
				ServerEncryptionName = serverEncryption.ToString().ToLowerInvariant(),
				ServerTrustCertificate = true,
				RequireClientTds8 = requireClientTds8
			};
			configuration.Authenticators.Add(new AuthenticatorElement
			{
				Name = "integration",
				Dll = typeof(SampleAuthenticator.SampleAuthenticator).Assembly.Location,
				Class = typeof(SampleAuthenticator.SampleAuthenticator).FullName ?? string.Empty
			});

			var listener = new TDSListener(service, configuration, _proxyCertificate);
			_ = GetLocalEndPoint(listener);
			return listener;
		}

		/// <summary>
		/// Fails the test with a useful message when the listener could not start, instead of throwing a
		/// bare <see cref="NullReferenceException"/> from the first use of the port.
		/// </summary>
		private static IPEndPoint GetLocalEndPoint(TDSListener listener) =>
			listener.LocalEndPoint ??
			throw new AssertFailedException("The proxy listener did not start; see the test output for the logged error.");

		/// <summary>
		/// Opens two readers at the same time; without MARS this throws on the second command. MARS
		/// traffic is post-login and is forwarded as opaque packets, so this exercises the forwarding
		/// loop rather than the login token parsing.
		/// </summary>
		private static async Task AssertMultipleActiveReadersAsync(SqlConnection connection)
		{
			await using var first = await new SqlCommand("SELECT 1 AS n", connection).ExecuteReaderAsync();
			Assert.IsTrue(await first.ReadAsync());
			await using var second = await new SqlCommand("SELECT 2 AS n", connection).ExecuteReaderAsync();
			Assert.IsTrue(await second.ReadAsync());
			Assert.AreEqual(1, first.GetInt32(0));
			Assert.AreEqual(2, second.GetInt32(0));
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


		private static async Task TrustProxyCertificateAsync(MsSqlContainer sqlServer, X509Certificate2 certificate)
		{
			var bundle = await sqlServer.ReadFileAsync("/etc/ssl/certs/ca-certificates.crt");
			var trustedCertificate = CreateCertificatePem(certificate);
			var combined = new byte[bundle.Length + trustedCertificate.Length];
			Buffer.BlockCopy(bundle, 0, combined, 0, bundle.Length);
			Buffer.BlockCopy(trustedCertificate, 0, combined, bundle.Length, trustedCertificate.Length);
			await sqlServer.CopyAsync(combined, "/etc/ssl/certs/ca-certificates.crt", 0, 0,
				UnixFileModes.UserRead | UnixFileModes.GroupRead | UnixFileModes.OtherRead);
		}

		private static byte[] CreateMsSqlConf(bool forceEncryption) =>
			System.Text.Encoding.ASCII.GetBytes(
				"[network]\n" +
				"forceencryption = " + (forceEncryption ? "1" : "0") + "\n" +
				"tlscert = /var/opt/mssql/certs/server.crt\n" +
				"tlskey = /var/opt/mssql/certs/server.key\n");

		private static byte[] CreateCertificatePem(X509Certificate2 certificate) =>
			System.Text.Encoding.ASCII.GetBytes(
				new string(PemEncoding.Write("CERTIFICATE", certificate.RawData)) + "\n");

		private static byte[] CreatePrivateKeyPem(X509Certificate2 certificate)
		{
			using var key = certificate.GetRSAPrivateKey() ??
				throw new InvalidOperationException("The test certificate has no RSA private key.");
			return System.Text.Encoding.ASCII.GetBytes(new string(PemEncoding.WriteString("PRIVATE KEY", key.ExportPkcs8PrivateKey())) + "\n");
		}

		public async ValueTask DisposeAsync()
		{
			await _sqlServer.DisposeAsync();
			_proxyCertificate.Dispose();
		}

	}
}
