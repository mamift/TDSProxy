using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using TDSProxy;
using TDSProxy.Configuration;

namespace TDSProxyTests
{
	/// <summary>
	/// Covers the configuration surface of the default server: everything the issue asks to be driven
	/// from a file has to bind from <c>appsettings.json</c> without the application configuration file
	/// that the Windows service relies on.
	/// </summary>
	[TestClass]
	public class ProxyServerOptionsTests
	{
		private static IConfiguration BuildConfiguration(string jsonPath) =>
			new ConfigurationBuilder()
				.SetBasePath(AppContext.BaseDirectory)
				.AddJsonFile(jsonPath, optional: false)
				.Build();

		[TestMethod]
		public void BindsClientConnectionAndTargets()
		{
			var configuration = BuildConfiguration("server-appsettings.json");
			var options = configuration.GetSection("Proxy").Get<ProxyServerOptions>();

			Assert.IsNotNull(options);
			Assert.AreEqual((ushort)1434, options.ClientConnection.ListenOnPort);
			Assert.AreEqual("cert-password", options.ClientConnection.CertificatePassword);
			Assert.IsTrue(options.ClientConnection.RequireClientTds8);
			Assert.IsFalse(options.ClientConnection.AllowUnencryptedConnections);

			Assert.AreEqual(2, options.Targets.Count);

			var strict = options.Targets.Single(t => t.Name == "sql-strict");
			Assert.AreEqual("sqlserver-strict", strict.ForwardToHost);
			Assert.AreEqual((ushort)1433, strict.ForwardToPort);
			Assert.AreEqual(ServerEncryptionMode.Strict, strict.ServerEncryption);
			Assert.IsFalse(strict.ServerTrustCertificate);
			Assert.AreEqual("sqlserver-strict.example.com", strict.ServerHostNameInCertificate);

			var optional = options.Targets.Single(t => t.Name == "sql-optional");
			Assert.AreEqual(ServerEncryptionMode.Optional, optional.ServerEncryption);
			Assert.IsTrue(optional.ServerTrustCertificate);
			// A per-target port overrides the shared client port so several servers can be proxied.
			Assert.AreEqual((ushort?)1445, optional.ListenOnPort);
		}

		[TestMethod]
		public void BindsAuthenticators()
		{
			var options = BuildConfiguration("server-appsettings.json").GetSection("Proxy").Get<ProxyServerOptions>();

			Assert.IsNotNull(options);
			Assert.AreEqual(1, options.ClientConnection.Authenticators.Count);
			var authenticator = options.ClientConnection.Authenticators[0];
			Assert.AreEqual("sample", authenticator.Name);
			StringAssert.EndsWith(authenticator.Dll, "SampleAuthenticator.dll");
			Assert.AreEqual("SampleAuthenticator.SampleAuthenticator", authenticator.Class);
		}

		[TestMethod]
		public void DefaultsAreUsableWhenKeysAreAbsent()
		{
			var options = new ProxyServerOptions();

			Assert.AreEqual((ushort)1433, options.ClientConnection.ListenOnPort);
			Assert.IsFalse(options.ClientConnection.RequireClientTds8);
			Assert.AreEqual(0, options.ClientConnection.Authenticators.Count);
			Assert.AreEqual(0, options.Targets.Count);
		}

		[TestMethod]
		public void CertificatePathIsRequired()
		{
			var options = new ClientConnectionOptions();

			var error = Assert.ThrowsExactly<InvalidOperationException>(() => ProxyCertificateLoader.Load(options));
			StringAssert.Contains(error.Message, "CertificatePath");
		}

		[TestMethod]
		public void TargetWithoutAuthenticatorsIsRejected()
		{
			using var server = new ProxyServer();
			var options = new ProxyServerOptions
			{
				ClientConnection = {ListenOnPort = 0},
				Targets =
				{
					new ProxyTargetOptions {Name = "no-auth", ForwardToHost = "127.0.0.1", ForwardToPort = 1433}
				}
			};

			using var certificate = TestCertificate.CreateServerCertificate();

			var error = Assert.ThrowsExactly<InvalidOperationException>(() => server.Start(options, certificate));
			StringAssert.Contains(error.Message, "No authenticators are configured");
		}
	}
}
