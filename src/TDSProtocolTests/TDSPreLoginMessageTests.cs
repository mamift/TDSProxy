using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using TDSProtocol;

namespace TDSProtocolTests
{
	[TestClass]
	public class TDSPreLoginMessageTests
	{
		[TestMethod]
		public void TestInterpretPayloadSimple()
		{
			TDSPreLoginMessage expected =
				new TDSPreLoginMessage
				{
					Version = new TDSPreLoginMessage.VersionInfo { Version = 0x09000000, SubBuild = 0x0000 },
					Encryption = TDSPreLoginMessage.EncryptionEnum.On,
					InstValidity = new byte[] { 0x00 },
					ThreadId = 0x00000DB8,
					Mars = TDSPreLoginMessage.MarsEnum.On
				};


			TDSPreLoginMessage actual = new TDSPreLoginMessage
			                            {
				                            Payload = new byte[]
				                                      {
					                                      0x00, 0x00, 0x1A, 0x00, 0x06, 0x01, 0x00, 0x20, 0x00, 0x01,
					                                      0x02, 0x00, 0x21, 0x00, 0x01, 0x03, 0x00, 0x22, 0x00, 0x04,
					                                      0x04, 0x00, 0x26, 0x00, 0x01, 0xFF, 0x09, 0x00, 0x00, 0x00,
					                                      0x00, 0x00, 0x01, 0x00, 0xB8, 0x0D, 0x00, 0x00, 0x01
				                                      }
			                            };
			actual.InterpretPayload();

			Assert.AreEqual(expected.Version, actual.Version);
			Assert.AreEqual(expected.Encryption, actual.Encryption);
			EnumerableAssert.AreEqual(expected.InstValidity, actual.InstValidity);
			Assert.AreEqual(expected.ThreadId, actual.ThreadId);
			Assert.AreEqual(expected.Mars, actual.Mars);
			Assert.AreEqual(expected.TraceId, actual.TraceId);
			Assert.AreEqual(expected.FedAuthRequired, actual.FedAuthRequired);
			EnumerableAssert.AreEqual(expected.Nonce, actual.Nonce);
		}

		[TestMethod]
		public void TestInterpretPayloadEmptyTrace()
		{
			TDSPreLoginMessage expected =
				new TDSPreLoginMessage
				{
					Version = new TDSPreLoginMessage.VersionInfo { Version = 0x09000000, SubBuild = 0x0000 },
					Encryption = TDSPreLoginMessage.EncryptionEnum.On,
					InstValidity = new byte[] { 0x00 },
					ThreadId = 0x00000DB8,
					Mars = TDSPreLoginMessage.MarsEnum.On
				};


			TDSPreLoginMessage actual = new TDSPreLoginMessage
			                            {
				                            Payload = new byte[]
				                                      {
					                                      0x00, 0x00, 0x1F, 0x00, 0x06, 0x01, 0x00, 0x25, 0x00, 0x01,
					                                      0x02, 0x00, 0x26, 0x00, 0x01, 0x03, 0x00, 0x27, 0x00, 0x04,
					                                      0x04, 0x00, 0x2B, 0x00, 0x01, 0x05, 0x00, 0x2C, 0x00, 0x00,
					                                      0xFF, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0xB8,
					                                      0x0D, 0x00, 0x00, 0x01
				                                      }
			                            };
			actual.InterpretPayload();

			Assert.AreEqual(expected.Version, actual.Version);
			Assert.AreEqual(expected.Encryption, actual.Encryption);
			EnumerableAssert.AreEqual(expected.InstValidity, actual.InstValidity);
			Assert.AreEqual(expected.ThreadId, actual.ThreadId);
			Assert.AreEqual(expected.Mars, actual.Mars);
			Assert.AreEqual(expected.TraceId, actual.TraceId);
			Assert.AreEqual(expected.FedAuthRequired, actual.FedAuthRequired);
			EnumerableAssert.AreEqual(expected.Nonce, actual.Nonce);
		}

		[TestMethod]
		public void TestUnknownEncryptionValueRoundTrip()
		{
			TDSPreLoginMessage msg =
				new TDSPreLoginMessage
				{
					Version = new TDSPreLoginMessage.VersionInfo { Version = 0x10000000, SubBuild = 0x0000 },
					Encryption = TDSPreLoginMessage.EncryptionEnum.Strict,
					InstValidity = new byte[] { 0x00 },
					ThreadId = 0x00000DB8,
					Mars = TDSPreLoginMessage.MarsEnum.Off
				};
			msg.GeneratePayload();

			// 0x04 was historically assumed to be the strict value. A live capture shows ODBC Driver 18.7
			// sending NotSupported (0x02); an unknown value must still round-trip rather than be dropped.
			var payload = msg.Payload ?? throw new AssertFailedException("GeneratePayload did not produce a payload.");
			Assert.AreEqual(0x04, payload[0x20]);

			TDSPreLoginMessage actual = new TDSPreLoginMessage { Payload = payload };
			actual.InterpretPayload();

			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.Strict, actual.Encryption);

			// Re-serialization must keep the strict value rather than falling back to a known 7.x one.
			actual.GeneratePayload();
			EnumerableAssert.AreEqual(msg.Payload, actual.Payload);
		}

		[TestMethod]
		public void TestTds80StrictClientPreLoginCapture()
		{
			// Captured from Microsoft ODBC Driver 18.7 (sqlcmd -N s) against SQL Server 2025 CU11 over
			// TLS 1.3 with ALPN tds/8.0. Strict clients send NotSupported (0x02): TLS is already the
			// transport, so there is no further encryption to negotiate.
			var payload = Convert.FromHexString(
				"00001F000601002500010200260001030027000404002B000105002C0024FF" +
				"120700010000" +
				"02" +
				"00" +
				"00000000" +
				"00" +
				"AEDB65E525632DF77C67B1A510AAB2970CF85C3B01DED5E5F7942E3BBDCBD75D00000000");

			var actual = new TDSPreLoginMessage { Payload = payload };
			actual.InterpretPayload();

			Assert.AreEqual(new TDSPreLoginMessage.VersionInfo { Version = 0x12070001, SubBuild = 0x0000 },
			                actual.Version);
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.NotSupported, actual.Encryption);
			EnumerableAssert.AreEqual(new byte[] { 0x00 }, actual.InstValidity);
			Assert.AreEqual<uint?>(0u, actual.ThreadId);
			Assert.AreEqual(TDSPreLoginMessage.MarsEnum.Off, actual.Mars);
			Assert.IsTrue(actual.TraceId.HasValue);
			Assert.AreEqual(20, actual.TraceId.Value.ActivityId.Length);

			// Re-serialization must preserve the observed wire form.
			actual.GeneratePayload();
			EnumerableAssert.AreEqual(payload, actual.Payload);
		}

		[TestMethod]
		public void TestTds80StrictServerPreLoginResponseCapture()
		{
			// Captured from SQL Server 2025 CU11 (17.0.5065.9) with network.forcestrict=1 answering the
			// strict client above. The server reports NotSupported (0x02) and omits THREADID/TRACEID data.
			var payload = Convert.FromHexString(
				"00001F0006010025000102002600010300270000" +
				"0400270001" +
				"0500280000" +
				"FF" +
				"110013C90000" +
				"02" +
				"00" +
				"00");

			var actual = new TDSPreLoginMessage { Payload = payload };
			actual.InterpretPayload();

			Assert.AreEqual(new TDSPreLoginMessage.VersionInfo { Version = 0x110013C9, SubBuild = 0x0000 },
			                actual.Version);
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.NotSupported, actual.Encryption);
			EnumerableAssert.AreEqual(new byte[] { 0x00 }, actual.InstValidity);
			Assert.IsNull(actual.ThreadId);
			Assert.AreEqual(TDSPreLoginMessage.MarsEnum.Off, actual.Mars);
			Assert.IsNull(actual.TraceId);

			// The proxy regenerates PRELOGIN responses, so keep verifying that the semantic values survive.
			actual.GeneratePayload();
			var reparsed = new TDSPreLoginMessage { Payload = actual.Payload };
			reparsed.InterpretPayload();
			Assert.AreEqual(TDSPreLoginMessage.EncryptionEnum.NotSupported, reparsed.Encryption);
			Assert.AreEqual(new TDSPreLoginMessage.VersionInfo { Version = 0x110013C9, SubBuild = 0x0000 },
			                reparsed.Version);
		}

		[TestMethod]
		public void TestGeneratePayloadSimple()
		{
			TDSPreLoginMessage msg =
				new TDSPreLoginMessage
				{
					Version = new TDSPreLoginMessage.VersionInfo { Version = 0x09000000, SubBuild = 0x0000 },
					Encryption = TDSPreLoginMessage.EncryptionEnum.On,
					InstValidity = new byte[] { 0x00 },
					ThreadId = 0x00000DB8,
					Mars = TDSPreLoginMessage.MarsEnum.On
				};
			msg.GeneratePayload();

			var expected = new byte[]
			{
				0x00, 0x00, 0x1A, 0x00, 0x06, 0x01, 0x00, 0x20, 0x00, 0x01, 0x02, 0x00, 0x21, 0x00, 0x01, 0x03,
				0x00, 0x22, 0x00, 0x04, 0x04, 0x00, 0x26, 0x00, 0x01, 0xFF, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x01, 0x00, 0xB8, 0x0D, 0x00, 0x00, 0x01
			};
			var actual = msg.Payload;

			EnumerableAssert.AreEqual(expected, actual);
		}
	}
}
