using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using TDSProtocol;

namespace TDSProtocolTests
{
	[TestClass]
	public class TDSLoginAckTokenTests
	{
		// Captured from SQL Server 2025 CU11 (17.0.5065.9) during the Phase 0 strict-encryption spike.
		// The TDSVersion field is 74 00 00 04 on the wire, i.e. big-endian 0x74000004.
		private const string CapturedLoginAck =
			"AD36000174000004164D006900630072006F0073006F00660074002000530051004C00200053006500" +
			"720076006500720000000000110013C9";

		[TestMethod]
		public void TestCapturedLoginAckRoundTrip()
		{
			var tokenBytes = Convert.FromHexString(CapturedLoginAck);

			TDSLoginAckToken token;
			using (var br = new BinaryReader(new MemoryStream(tokenBytes)))
				token = (TDSLoginAckToken)TDSToken.ReadFromBinaryReader(null, br, 0);

			Assert.AreEqual(0x74000004u, token.TDSVersion);
			Assert.AreEqual(1, token.Interface);
			Assert.AreEqual("Microsoft SQL Server\0\0", token.ProgName);
			Assert.AreEqual(new TDSLoginAckToken.ProgVersionStruct
			                {
				                MajorVer = 0x11,
				                MinorVer = 0x00,
				                BuildNumHi = 0x13,
				                BuildNumLo = 0xC9
			                },
			                token.ProgVersion);
			Assert.AreEqual(54, token.Length);
			Assert.AreEqual(57, token.ReceivedLength);

			// Regenerating a login response must reproduce the captured token byte-for-byte: the proxy
			// re-serializes the tokens it parsed before forwarding them to the client.
			using (var ms = new MemoryStream())
			{
				using (var bw = new BinaryWriter(ms, System.Text.Encoding.Unicode, true))
					token.WriteToBinaryWriter(bw);
				EnumerableAssert.AreEqual(tokenBytes, ms.ToArray());
			}
		}
	}
}
