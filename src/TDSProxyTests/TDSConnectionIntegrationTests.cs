using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SampleAuthenticator;
using TDSProtocol;
using TDSProxy;
using TDSProxy.Configuration;

namespace TDSProxyTests
{
	/// <summary>
	/// Drives a real <see cref="TDSListener"/> with hand-written TDS clients and fake servers, without
	/// SQL Server or Docker. These tests pin the handshake shape: a strict client is detected from its
	/// TLS ClientHello, a 7.x client still tunnels TLS after PRELOGIN, and the server leg can sit behind
	/// its own TLS session.
	/// </summary>
	[TestClass]
	public class TDSConnectionIntegrationTests
	{
		private const ushort PacketSize = 4096;
		private const string Tds80ApplicationProtocol = "tds/8.0";

		[TestMethod]
		public async Task TestStrictClientStartsWithTlsAndSkipsPreloginHandshake()
		{
			using var capture = new LogCapture();
			using var certificate = TestCertificate.CreateServerCertificate();
			await using var server = new FakeTdsServer(TDSPreLoginMessage.EncryptionEnum.NotSupported);
			var serverTask = server.ServeAsync();

			using var service = new TDSProxyService();
			using var listener = CreateListener(service, certificate, server.Port, ServerEncryptionMode.Optional);
			await LoginAsStrictClientAsync(GetLocalEndPoint(listener).Port);

			var received = await serverTask.WaitAsync(TimeSpan.FromSeconds(30));
			Assert.IsTrue(capture.Messages.Any(message => message.Contains("opened with a TLS ClientHello")),
				"The proxy did not detect the strict client from its TLS ClientHello.");
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.NotSupported, received.PreLogin.Encryption,
				"A strict client's PRELOGIN must be forwarded to a plaintext server leg as NotSupported.");
			Assert.AreEqual(0x74000004u, received.Login7.TdsVersion,
				"A strict client's TDS 8.0 LOGIN7 version must be clamped before it reaches a 7.x server.");
		}

		[TestMethod]
		public async Task TestTds7ClientTunnelsTlsAfterPrelogin()
		{
			using var capture = new LogCapture();
			using var certificate = TestCertificate.CreateServerCertificate();
			await using var server = new FakeTdsServer(TDSPreLoginMessage.EncryptionEnum.NotSupported);
			var serverTask = server.ServeAsync();

			using var service = new TDSProxyService();
			using var listener = CreateListener(service, certificate, server.Port, ServerEncryptionMode.Optional);
			await LoginAsTds7ClientAsync(GetLocalEndPoint(listener).Port);

			var received = await serverTask.WaitAsync(TimeSpan.FromSeconds(30));
			Assert.IsFalse(capture.Messages.Any(message => message.Contains("opened with a TLS ClientHello")),
				"A 7.x client must not be detected as a strict client.");
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.NotSupported, received.PreLogin.Encryption);
			Assert.AreEqual(0x74000004u, received.Login7.TdsVersion);
		}

		[TestMethod]
		public async Task TestRequireClientTds8RejectsTds7Client()
		{
			using var capture = new LogCapture();
			using var certificate = TestCertificate.CreateServerCertificate();
			await using var server = new FakeTdsServer(TDSPreLoginMessage.EncryptionEnum.NotSupported);

			using var service = new TDSProxyService();
			using var listener = CreateListener(service, certificate, server.Port, ServerEncryptionMode.Optional,
				requireClientTds8: true);

			// A rejected client must see an orderly end of stream, not a connection reset: the proxy
			// shuts its send side down before closing, so the FIN (not RST) reaches the client. That is
			// what a real SQL client reports as "the server closed the connection"; a reset surfaces as
			// "An existing connection was forcibly closed by the remote host" and is a proxy bug.
			await Assert.ThrowsExactlyAsync<EndOfStreamException>(() => LoginAsTds7ClientAsync(GetLocalEndPoint(listener).Port));
			Assert.IsTrue(capture.Messages.Any(message => message.Contains("requireClientTds8 is set")),
				"The proxy did not log the requireClientTds8 rejection.");
		}

		[TestMethod]
		public async Task TestRequireClientTds8RejectsStrictClientWithoutAlpn()
		{
			using var capture = new LogCapture();
			using var certificate = TestCertificate.CreateServerCertificate();
			await using var server = new FakeTdsServer(TDSPreLoginMessage.EncryptionEnum.NotSupported);

			using var service = new TDSProxyService();
			using var listener = CreateListener(service, certificate, server.Port, ServerEncryptionMode.Optional,
				requireClientTds8: true);

			try
			{
				await LoginAsStrictClientAsync(GetLocalEndPoint(listener).Port, offerAlpn: false);
				Assert.Fail("A strict client without the tds/8.0 ALPN protocol must be rejected when requireClientTds8 is set.");
			}
			catch (AuthenticationException)
			{
				// The TLS stack itself refused to negotiate a session without a common ALPN protocol.
			}
			catch (IOException)
			{
				// The handshake succeeded but the proxy dropped the connection before PRELOGIN.
			}
		}

		[TestMethod]
		public async Task TestStrictServerLegStartsWithTls()
		{
			using var capture = new LogCapture();
			using var certificate = TestCertificate.CreateServerCertificate();
			await using var server = new FakeTdsServer(TDSPreLoginMessage.EncryptionEnum.NotSupported, strictServer: true, certificate: certificate);
			var serverTask = server.ServeAsync();

			using var service = new TDSProxyService();
			using var listener = CreateListener(service, certificate, server.Port, ServerEncryptionMode.Strict);
			await LoginAsTds7ClientAsync(GetLocalEndPoint(listener).Port);

			var received = await serverTask.WaitAsync(TimeSpan.FromSeconds(30));
			Assert.IsTrue(capture.Messages.Any(message => message.Contains("Established TDS 8.0 strict TLS session with server")),
				"The proxy did not complete the strict TLS handshake with the server leg.");
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.NotSupported, received.PreLogin.Encryption,
				"TDS 8.0 strict does not negotiate encryption through PRELOGIN.");
			Assert.AreEqual(0x74000004u, received.Login7.TdsVersion);
		}

		[TestMethod]
		public async Task TestMandatoryServerLegStartsTlsAfterPrelogin()
		{
			using var capture = new LogCapture();
			using var certificate = TestCertificate.CreateServerCertificate();
			await using var server = new FakeTdsServer(TDSPreLoginMessage.EncryptionEnum.On, certificate: certificate);
			var serverTask = server.ServeAsync();

			using var service = new TDSProxyService();
			using var listener = CreateListener(service, certificate, server.Port, ServerEncryptionMode.Mandatory);
			await LoginAsTds7ClientAsync(GetLocalEndPoint(listener).Port);

			var received = await serverTask.WaitAsync(TimeSpan.FromSeconds(30));
			Assert.IsTrue(capture.Messages.Any(message => message.Contains("Established TDS 7.x TLS session with server")),
				"The proxy did not complete the tunnelled TLS handshake with the server leg.");
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.On, received.PreLogin.Encryption,
				"The proxy did not ask a mandatory server leg for encryption.");
			Assert.AreEqual(0x74000004u, received.Login7.TdsVersion);
		}

		[TestMethod]
		public async Task TestMandatoryServerLegAcceptsRequiredEncryption()
		{
			using var capture = new LogCapture();
			using var certificate = TestCertificate.CreateServerCertificate();
			// A server with Force Encryption = Yes upgrades a client that did not ask for encryption by
			// answering Required. The proxy asks On, so SQL Server normally answers On, but the
			// mandatory leg must satisfy either value.
			await using var server = new FakeTdsServer(TDSPreLoginMessage.EncryptionEnum.Required, certificate: certificate);
			var serverTask = server.ServeAsync();

			using var service = new TDSProxyService();
			using var listener = CreateListener(service, certificate, server.Port, ServerEncryptionMode.Mandatory);
			await LoginAsTds7ClientAsync(GetLocalEndPoint(listener).Port);

			var received = await serverTask.WaitAsync(TimeSpan.FromSeconds(30));
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.On, received.PreLogin.Encryption,
				"The proxy did not ask a mandatory server leg for encryption.");
			Assert.IsTrue(
				capture.Messages.Any(message => message.Contains("accepted mandatory encryption with PRELOGIN ENCRYPTION = Required")),
				"The proxy did not accept the server's Required response.");
			Assert.IsTrue(capture.Messages.Any(message => message.Contains("Established TDS 7.x TLS session with server")),
				"The proxy did not complete the tunnelled TLS handshake with the server leg.");
		}

		/// <summary>
		/// The issue #3 requirement: a client connection is logged with metadata only (endpoints, target
		/// name, times and lifetime) and never with credentials, so operators can account for connections
		/// without collecting sensitive data.
		/// </summary>
		[TestMethod]
		public async Task TestConnectionOpenAndCloseLogMetadataOnly()
		{
			using var capture = new LogCapture();
			using var certificate = TestCertificate.CreateServerCertificate();
			await using var server = new FakeTdsServer(TDSPreLoginMessage.EncryptionEnum.NotSupported);
			var serverTask = server.ServeAsync();

			using var service = new TDSProxyService();
			using var listener = CreateListener(service, certificate, server.Port, ServerEncryptionMode.Optional);
			await LoginAsTds7ClientAsync(GetLocalEndPoint(listener).Port);

			await serverTask.WaitAsync(TimeSpan.FromSeconds(30));

			var open = capture.Messages.SingleOrDefault(m => m.Contains("logged in after"));
			Assert.IsNotNull(open, "The proxy did not log the connection open line.");
			StringAssert.Contains(open, "fake", "The open line must name the target the listener serves.");
			StringAssert.Contains(open, "client TDS");

			// The fake server leaves its side of the connection open, so the proxy only notices the
			// disconnect once the service is stopped; that shutdown is what emits the close line.
			service.Stop();

			var close = await WaitForLogAsync(capture, "closed after");
			StringAssert.Contains(close, "ms", "The close line must report the lifetime.");

			// Credentials must never reach the log, even though the fake client sent them in LOGIN7.
			const string password = "fake-password";
			Assert.IsFalse(capture.Messages.Any(m => m.Contains(password)),
				"A credential appeared in the log; connection logging must be metadata only.");
		}

		/// <summary>
		/// Polls the capture until a line containing <paramref name="fragment"/> appears. Connection teardown
		/// runs on the proxy's own thread, so the close line is never guaranteed to be there the moment the
		/// client's socket closes.
		/// </summary>
		private static async Task<string> WaitForLogAsync(LogCapture capture, string fragment)
		{
			var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
			while (DateTime.UtcNow < deadline)
			{
				var match = capture.Messages.FirstOrDefault(message => message.Contains(fragment));
				if (match != null)
					return match;
				await Task.Delay(50);
			}

			throw new AssertFailedException($"The proxy never logged a line containing '{fragment}'.");
		}

		private static TDSListener CreateListener(TDSProxyService service, X509Certificate2 certificate, int forwardToPort,
		                                          ServerEncryptionMode serverEncryption, bool requireClientTds8 = false)
		{
			var configuration = new ListenerElement
			{
				Name = "fake",
				ListenOnPort = 0,
				ForwardToHost = "127.0.0.1",
				ForwardToPort = (ushort)forwardToPort,
				SslCertStoreName = StoreName.My,
				SslCertStoreLocation = StoreLocation.CurrentUser,
				SslCertSubjectThumbprint = certificate.Thumbprint,
				ServerEncryptionName = serverEncryption.ToString().ToLowerInvariant(),
				ServerTrustCertificate = true,
				RequireClientTds8 = requireClientTds8
			};
			configuration.Authenticators.Add(new AuthenticatorElement
			{
				Name = "fake",
				Dll = typeof(SampleAuthenticator.SampleAuthenticator).Assembly.Location,
				Class = typeof(SampleAuthenticator.SampleAuthenticator).FullName ?? string.Empty
			});

			var listener = new TDSListener(service, configuration, certificate);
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

		/// <summary>TDS 8.0: TLS first, with ALPN, then PRELOGIN and LOGIN7 inside the TLS session.</summary>
		private static async Task LoginAsStrictClientAsync(int port, bool offerAlpn = true)
		{
			using var client = new TcpClient();
			await client.ConnectAsync(IPAddress.Loopback, port);
			await using var ssl = new SslStream(client.GetStream(), false, (sender, certificate, chain, errors) => true);
			await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
			{
				TargetHost = "tdsproxy.test",
				ApplicationProtocols = offerAlpn
					? new List<SslApplicationProtocol> {new SslApplicationProtocol(Tds80ApplicationProtocol)}
					: null
			});
			if (offerAlpn)
				Assert.AreEqual(Tds80ApplicationProtocol, ssl.NegotiatedApplicationProtocol.ToString());

			await CreatePreLogin(TDSPreLoginMessage.EncryptionEnum.NotSupported).WriteAsPacketsAsync(ssl, PacketSize, 0);
			var response = await ReadPreLoginResponseAsync(ssl);
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.NotSupported, response.Encryption);

			await CreateLogin7(0x08000000).WriteAsPacketsAsync(ssl, PacketSize, 0);
			AssertLoginAck(await ReadMessageAsync(ssl));
		}

		/// <summary>TDS 7.x: PRELOGIN in the clear, then the tunnelled TLS handshake, then LOGIN7.</summary>
		private static async Task LoginAsTds7ClientAsync(int port)
		{
			using var client = new TcpClient();
			await client.ConnectAsync(IPAddress.Loopback, port);
			var stream = client.GetStream();

			await CreatePreLogin(TDSPreLoginMessage.EncryptionEnum.On).WriteAsPacketsAsync(stream, PacketSize, 0);
			var response = await ReadPreLoginResponseAsync(stream);
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.On, response.Encryption);

			var adapter = new TdsTlsPacketStream(stream, TDSMessageType.PreLogin, PacketSize, 0, "fake client")
			{
				Wrapping = true
			};
			await using var ssl = new SslStream(adapter, false, (sender, certificate, chain, errors) => true);
			await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {TargetHost = "tdsproxy.test"});
			adapter.Wrapping = false;

			await CreateLogin7(0x74000004).WriteAsPacketsAsync(ssl, PacketSize, 0);
			AssertLoginAck(await ReadMessageAsync(ssl));
		}

		private static TDSPreLoginMessage CreatePreLogin(TDSPreLoginMessage.EncryptionEnum encryption) =>
			new TDSPreLoginMessage
			{
				Version = new TDSPreLoginMessage.VersionInfo {Version = 0x10000000, SubBuild = 0},
				Encryption = encryption,
				InstValidity = new byte[] {0x00},
				ThreadId = 0,
				Mars = TDSPreLoginMessage.MarsEnum.Off
			};

		private static TDSLogin7Message CreateLogin7(uint tdsVersion) =>
			new TDSLogin7Message
			{
				TdsVersion = tdsVersion,
				PacketSize = PacketSize,
				ClientProgVer = 0x10000000,
				ClientPid = (uint)Environment.ProcessId,
				OptionFlags1 = TDSLogin7Message.OptionFlags1Enum.ByteOrderX86 |
				              TDSLogin7Message.OptionFlags1Enum.CharsetASCII |
				              TDSLogin7Message.OptionFlags1Enum.FloatFormatIEEE754,
				OptionFlags2 = TDSLogin7Message.OptionFlags2Enum.ODBC,
				TypeFlags = TDSLogin7Message.TypeFlagsEnum.SqlTypeDefault,
				OptionFlags3 = TDSLogin7Message.OptionFlags3Enum.UnknownCollationHandlingRestricted,
				ClientTimeZone = 0,
				ClientLCID = (TDSLogin7Message.ClientLCIDEnum)0x0409,
				HostName = "fake-client",
				UserName = "fake-user",
				Password = "fake-password",
				AppName = "TDSProxyTests",
				ClientInterfaceName = "ODBC",
				Database = "master",
				ClientID = new byte[] {0x00, 0x50, 0x8B, 0xE2, 0xB7, 0x8F}
			};

		private static async Task<TDSMessage> ReadMessageAsync(Stream stream)
		{
			var packets = await TDSPacket.ReadAsync(stream);
			return TDSMessage.FromPackets(packets) ??
			       throw new AssertFailedException("The fake server sent no complete TDS message.");
		}

		/// <summary>
		/// SQL Server answers PRELOGIN with TabularResult packets, so the packet type has to be overridden
		/// to parse the response as a PRELOGIN message.
		/// </summary>
		private static async Task<TDSPreLoginMessage> ReadPreLoginResponseAsync(Stream stream)
		{
			var packets = await TDSPacket.ReadAsync(stream);
			var message = TDSMessage.FromPackets(packets, TDSMessageType.PreLogin) ??
			              throw new AssertFailedException("The fake server sent no PRELOGIN response.");
			return (TDSPreLoginMessage)message;
		}

		private static void AssertLoginAck(TDSMessage message)
		{
			Assert.AreEqual(TDSMessageType.TabularResult, message.MessageType);
			var loginAck = ((TDSTabularDataMessage)message).Tokens.OfType<TDSLoginAckToken>().SingleOrDefault();
			Assert.IsNotNull(loginAck, "The proxy did not forward a LOGINACK to the client.");
			Assert.AreEqual(0x74000004u, loginAck.TDSVersion);
		}

		/// <summary>
		/// Stands in for SQL Server. It reads PRELOGIN and LOGIN7 and answers with a LOGINACK; when
		/// <paramref name="strictServer"/> is set it accepts TLS before PRELOGIN and speaks ALPN
		/// <c>tds/8.0</c>.
		/// </summary>
		private sealed class FakeTdsServer : IAsyncDisposable
		{
			private readonly TcpListener _listener;
			private readonly TDSPreLoginMessage.EncryptionEnum _responseEncryption;
			private readonly bool _strictServer;
			private readonly X509Certificate2? _certificate;
			private TcpClient? _client;

			public FakeTdsServer(TDSPreLoginMessage.EncryptionEnum responseEncryption, bool strictServer = false,
			                     X509Certificate2? certificate = null)
			{
				_responseEncryption = responseEncryption;
				_strictServer = strictServer;
				_certificate = certificate;
				_listener = new TcpListener(IPAddress.Loopback, 0);
				_listener.Start();
			}

			public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

			public async Task<ReceivedLogin> ServeAsync()
			{
				var client = await _listener.AcceptTcpClientAsync();
				_client = client;
				Stream stream = client.GetStream();
				if (_strictServer)
				{
					var ssl = new SslStream(stream, false, (sender, certificate, chain, errors) => true);
					await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
					{
						ServerCertificate = _certificate,
						ApplicationProtocols = new List<SslApplicationProtocol> {new SslApplicationProtocol(Tds80ApplicationProtocol)}
					});
					Assert.AreEqual(Tds80ApplicationProtocol, ssl.NegotiatedApplicationProtocol.ToString());
					stream = ssl;
				}

				var preLogin = (TDSPreLoginMessage)await ReadMessageAsync(stream);
				// SQL Server answers PRELOGIN with TabularResult packets, not PreLogin packets.
				await CreatePreLoginResponse(_responseEncryption).WriteAsPacketsAsync(stream, PacketSize, 0,
					overrideMessageType: TDSMessageType.TabularResult);

				if (!_strictServer &&
				    (_responseEncryption == TDSPreLoginMessage.EncryptionEnum.On ||
				     _responseEncryption == TDSPreLoginMessage.EncryptionEnum.Required))
				{
					// A 7.x server that accepts or requires encryption upgrades to TLS before LOGIN7.
					var adapter = new TdsTlsPacketStream(stream, TDSMessageType.TabularResult, PacketSize, 0, "fake server")
					{
						Wrapping = true
					};
					var ssl = new SslStream(adapter, false, (sender, certificate, chain, errors) => true);
					await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
					{
						ServerCertificate = _certificate,
						ApplicationProtocols = new List<SslApplicationProtocol> {new SslApplicationProtocol(Tds80ApplicationProtocol)}
					});
					adapter.Wrapping = false;
					stream = ssl;
				}

				var login7 = (TDSLogin7Message)await ReadMessageAsync(stream);
				await CreateLoginResponse().WriteAsPacketsAsync(stream, PacketSize, 0);
				return new ReceivedLogin(preLogin, login7);
			}

			private static TDSPreLoginMessage CreatePreLoginResponse(TDSPreLoginMessage.EncryptionEnum encryption) =>
				new TDSPreLoginMessage
				{
					Version = new TDSPreLoginMessage.VersionInfo {Version = 0x10001F00, SubBuild = 0},
					Encryption = encryption,
					InstValidity = new byte[] {0x00},
					ThreadId = 0,
					Mars = TDSPreLoginMessage.MarsEnum.Off
				};

			private static TDSTabularDataMessage CreateLoginResponse()
			{
				var response = new TDSTabularDataMessage();
				response.AddTokens(
					new TestLoginAckToken(response)
					{
						Interface = 1,
						TDSVersion = 0x74000004,
						ProgName = "Fake SQL Server",
						ProgVersion = new TDSLoginAckToken.ProgVersionStruct {MajorVer = 16, MinorVer = 0, BuildNumHi = 0, BuildNumLo = 0}
					},
					new TDSDoneToken(response) {Status = TDSDoneToken.StatusEnum.Final});
				return response;
			}

			public async ValueTask DisposeAsync()
			{
				_client?.Dispose();
				_listener.Stop();
				await Task.CompletedTask;
			}

			public sealed class ReceivedLogin
			{
				public ReceivedLogin(TDSPreLoginMessage preLogin, TDSLogin7Message login7)
				{
					PreLogin = preLogin;
					Login7 = login7;
				}

				public TDSPreLoginMessage PreLogin { get; }
				public TDSLogin7Message Login7 { get; }
			}
		}

		/// <summary><see cref="TDSLoginAckToken"/> has a protected constructor, so expose it for the fake server.</summary>
		private sealed class TestLoginAckToken : TDSLoginAckToken
		{
			public TestLoginAckToken(TDSTokenStreamMessage owningMessage) : base(owningMessage)
			{
			}
		}
	}
}
