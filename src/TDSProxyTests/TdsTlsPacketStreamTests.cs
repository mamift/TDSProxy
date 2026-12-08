using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using TDSProtocol;
using TDSProxy;

namespace TDSProxyTests
{
	[TestClass]
	public class TdsTlsPacketStreamTests
	{
		private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(30);

		[TestMethod]
		public async Task TestWriteWrapsInConfiguredPacketType()
		{
			var payload = new byte[] {0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04};
			var inner = new MemoryStream();
			var adapter = new TdsTlsPacketStream(inner, TDSMessageType.TabularResult, 4096, 42, "test")
			{
				Wrapping = true
			};

			await adapter.WriteAsync(payload, 0, payload.Length).WaitAsync(TestTimeout);

			var written = inner.ToArray();
			Assert.AreNotEqual(0, written.Length);
			Assert.AreEqual((byte)TDSMessageType.TabularResult, written[0]);

			var packets = (await TDSPacket.ReadAsync(new MemoryStream(written))
			                      .WaitAsync(TestTimeout)).ToList();
			Assert.AreEqual(1, packets.Count);
			CollectionAssert.AreEqual(payload, packets[0].Payload);
			Assert.AreEqual((ushort)42, packets[0].SPID);
		}

		[TestMethod]
		public async Task TestReadUnwrapsPreLoginPackets()
		{
			var payload = BuildPayload(0x16, 300);
			var wrapped = await WrapAsPackets(payload, 100, TDSMessageType.PreLogin);
			var adapter = new TdsTlsPacketStream(new MemoryStream(wrapped), TDSMessageType.TabularResult, 4096, 7, "test")
			{
				Wrapping = true
			};

			var read = await ReadExactlyAsync(adapter, payload.Length);
			CollectionAssert.AreEqual(payload, read);
		}

		/// <summary>
		/// TDS 8.0 servers answer the client-leg TLS handshake in TabularResult packets, not PRELOGIN ones.
		/// This was the server-leg direction and must unwrap as well.
		/// </summary>
		[TestMethod]
		public async Task TestReadUnwrapsTabularResultPackets()
		{
			var payload = BuildPayload(0x16, 300);
			var wrapped = await WrapAsPackets(payload, 100, TDSMessageType.TabularResult);
			var adapter = new TdsTlsPacketStream(new MemoryStream(wrapped), TDSMessageType.PreLogin, 4096, 7, "test")
			{
				Wrapping = true
			};

			var read = await ReadExactlyAsync(adapter, payload.Length);
			CollectionAssert.AreEqual(payload, read);
		}

		[TestMethod]
		public async Task TestPartialReadsSpanPackets()
		{
			var payload = BuildPayload(0x16, 400);
			var wrapped = await WrapAsPackets(payload, 100, TDSMessageType.PreLogin);
			var adapter = new TdsTlsPacketStream(new MemoryStream(wrapped), TDSMessageType.TabularResult, 4096, 7, "test")
			{
				Wrapping = true
			};

			// Read in odd-sized slices to force the adapter to buffer the remains of a multi-packet wrapper.
			var received = new List<byte>();
			var buffer = new byte[37];
			while (received.Count < payload.Length)
			{
				var count = await adapter.ReadAsync(buffer, 0, buffer.Length).WaitAsync(TestTimeout);
				Assert.AreNotEqual(0, count, "stream ended before the whole payload was read");
				received.AddRange(buffer.Take(count));
			}

			CollectionAssert.AreEqual(payload, received);
		}

		/// <summary>
		/// TDS 7.x clients tunnel only the handshake. When the peer starts sending raw TLS records, the
		/// adapter must stop wrapping its own writes as well, or a post-handshake record (a TLS 1.3
		/// session ticket, for example) reaches the peer as a TDS packet and breaks its TLS engine.
		/// </summary>
		[TestMethod]
		public async Task TestRawPeerRecordSwitchesWrappingOff()
		{
			var rawRecord = new byte[] {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
			var inner = new MemoryStream();
			inner.Write(rawRecord, 0, rawRecord.Length);
			inner.Position = 0;
			var adapter = new TdsTlsPacketStream(inner, TDSMessageType.TabularResult, 4096, 0, "test")
			{
				Wrapping = true
			};

			var read = await ReadExactlyAsync(adapter, rawRecord.Length);
			CollectionAssert.AreEqual(rawRecord, read);
			Assert.IsFalse(adapter.Wrapping, "the adapter should mirror the peer's switch to raw TLS");

			var reply = new byte[] {0x17, 0x03, 0x03, 0x00, 0x01, 0x00};
			await adapter.WriteAsync(reply, 0, reply.Length).WaitAsync(TestTimeout);

			var written = inner.ToArray().Skip(rawRecord.Length).ToArray();
			CollectionAssert.AreEqual(reply, written, "post-handshake writes must not be TDS-wrapped");
		}

		[TestMethod]
		public async Task TestNonWrappingModePassesBytesThrough()
		{
			var input = new byte[] {0x04, 0x01, 0x02};
			var reader = new TdsTlsPacketStream(new MemoryStream(input), TDSMessageType.TabularResult, 4096, 0, "test");

			var buffer = new byte[input.Length];
			Assert.AreEqual(input.Length, await reader.ReadAsync(buffer, 0, buffer.Length).WaitAsync(TestTimeout));
			CollectionAssert.AreEqual(input, buffer);

			var output = new MemoryStream();
			var writer = new TdsTlsPacketStream(output, TDSMessageType.TabularResult, 4096, 0, "test");
			await writer.WriteAsync(input, 0, input.Length).WaitAsync(TestTimeout);
			CollectionAssert.AreEqual(input, output.ToArray());
		}

		/// <summary>
		/// End-to-end check of the handshake path used by both legs: TLS records are tunnelled in TDS
		/// packets while <c>Wrapping</c> is on, and become plain pass-through once it is switched off.
		/// </summary>
		[TestMethod]
		public async Task TestTlsHandshakeOverPacketWrappingAdapters()
		{
			using var certificate = CreateSelfSignedCertificate();
			var listener = new TcpListener(IPAddress.Loopback, 0);
			listener.Start();
			try
			{
				var port = ((IPEndPoint)listener.LocalEndpoint).Port;
				var serverTask = Task.Run(async () =>
					{
						using var client = await listener.AcceptTcpClientAsync().WaitAsync(TestTimeout);
						var stream = client.GetStream();
						var adapter = new TdsTlsPacketStream(stream, TDSMessageType.TabularResult, 4096, 0, "client")
						{
							Wrapping = true
						};
						using var ssl = new SslStream(adapter, false);
						await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
						                                    {
							                                    ServerCertificate = certificate
						                                    })
						         .WaitAsync(TestTimeout);
						adapter.Wrapping = false;

						var reply = Encoding.ASCII.GetBytes("from-server");
						await ssl.WriteAsync(reply, 0, reply.Length).WaitAsync(TestTimeout);

						var received = new byte[12];
						await ReadExactlyAsync(ssl, received, TestTimeout);
						return Encoding.ASCII.GetString(received);
					});

				using (var client = new TcpClient())
				{
					await client.ConnectAsync(IPAddress.Loopback, port).WaitAsync(TestTimeout);
					var stream = client.GetStream();
					var adapter = new TdsTlsPacketStream(stream, TDSMessageType.PreLogin, 4096, 0, "server")
					{
						Wrapping = true
					};
					using var ssl = new SslStream(adapter, false, (sender, cert, chain, errors) => true);
					await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
					                                    {
						                                    TargetHost = "localhost"
					                                    })
					         .WaitAsync(TestTimeout);
					adapter.Wrapping = false;

					var message = Encoding.ASCII.GetBytes("from-client!");
					await ssl.WriteAsync(message, 0, message.Length).WaitAsync(TestTimeout);

					var received = new byte[11];
					await ReadExactlyAsync(ssl, received, TestTimeout);
					Assert.AreEqual("from-server", Encoding.ASCII.GetString(received));
				}

				Assert.AreEqual("from-client!", await serverTask.WaitAsync(TestTimeout));
			}
			finally
			{
				listener.Stop();
			}
		}

		private static byte[] BuildPayload(byte first, int length)
		{
			var payload = new byte[length];
			payload[0] = first;
			for (var i = 1; i < payload.Length; i++)
				payload[i] = (byte)i;
			return payload;
		}

		private static async Task<byte[]> WrapAsPackets(byte[] payload, ushort packetLength, TDSMessageType type)
		{
			var stream = new MemoryStream();
			var message = new TDSPreLoginMessage {SslPayload = payload};
			await message.WriteAsPacketsAsync(stream,
			                                  packetLength,
			                                  0,
			                                  overrideMessageType: type,
			                                  cancellationToken: System.Threading.CancellationToken.None);
			return stream.ToArray();
		}

		private static async Task<byte[]> ReadExactlyAsync(Stream stream, int length, TimeSpan timeout)
		{
			var buffer = new byte[length];
			var offset = 0;
			while (offset < buffer.Length)
			{
				var read = await stream.ReadAsync(buffer, offset, buffer.Length - offset).WaitAsync(timeout);
				Assert.AreNotEqual(0, read, "stream ended before all expected bytes arrived");
				offset += read;
			}

			return buffer;
		}

		private static Task<byte[]> ReadExactlyAsync(Stream stream, int length)
		{
			return ReadExactlyAsync(stream, length, TestTimeout);
		}

		private static async Task ReadExactlyAsync(Stream stream, byte[] buffer, TimeSpan timeout)
		{
			var offset = 0;
			while (offset < buffer.Length)
			{
				var read = await stream.ReadAsync(buffer, offset, buffer.Length - offset).WaitAsync(timeout);
				Assert.AreNotEqual(0, read, "stream ended before all expected bytes arrived");
				offset += read;
			}
		}

		private static X509Certificate2 CreateSelfSignedCertificate()
		{
			using var rsa = RSA.Create(2048);
			var request = new CertificateRequest("CN=localhost",
			                                     rsa,
			                                     HashAlgorithmName.SHA256,
			                                     RSASignaturePadding.Pkcs1);
			var sanBuilder = new SubjectAlternativeNameBuilder();
			sanBuilder.AddDnsName("localhost");
			request.CertificateExtensions.Add(sanBuilder.Build());
			request.CertificateExtensions.Add(
				new X509EnhancedKeyUsageExtension(new OidCollection {new Oid("1.3.6.1.5.5.7.3.1")}, false));
			using var certificate =
				request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
			// Re-import through PFX so the private key is usable by SslStream on macOS as well.
			return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
		}
	}
}
