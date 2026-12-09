using Microsoft.VisualStudio.TestTools.UnitTesting;

using TDSProtocol;

namespace TDSProtocolTests
{
	[TestClass]
	public class TdsVersionLevelTests
	{
		[TestMethod]
		[DataRow(0x07000000, TdsVersionLevel.Tds70)]
		[DataRow(0x71000001, TdsVersionLevel.Tds71)]
		[DataRow(0x72090002, TdsVersionLevel.Tds72)]
		[DataRow(0x730A0003, TdsVersionLevel.Tds73A)]
		[DataRow(0x730B0003, TdsVersionLevel.Tds73B)]
		[DataRow(0x74000004, TdsVersionLevel.Tds74)]
		[DataRow(0x08000000, TdsVersionLevel.Tds80)]
		[DataRow(0x00000000, TdsVersionLevel.Unknown)]
		public void TestLevelOf(int tdsVersion, TdsVersionLevel expected)
		{
			Assert.AreEqual(expected, TdsVersions.LevelOf((uint)tdsVersion));
		}

		[TestMethod]
		public void TestTds80UsesTds74Layouts()
		{
			// TDS 8.0 only changes the transport; its LOGIN7 and token layouts are the 7.4 ones even though
			// the raw version DWORD (0x08000000) is numerically below every TDS 7.x value.
			Assert.IsTrue(TdsVersions.IsAtLeast72(TdsVersions.Tds80));
			Assert.IsTrue(TdsVersions.IsAtLeast74(TdsVersions.Tds80));
		}

		[TestMethod]
		public void TestTds73BIsNotAtLeast74()
		{
			Assert.IsTrue(TdsVersions.IsAtLeast72(TdsVersions.Tds73B));
			Assert.IsFalse(TdsVersions.IsAtLeast74(TdsVersions.Tds73B));
		}

		[TestMethod]
		public void TestClampTo74()
		{
			// A strict client's 0x08000000 must be rewritten for a plaintext 7.x server leg.
			Assert.AreEqual(TdsVersions.Tds74, TdsVersions.ClampTo74(TdsVersions.Tds80));
			Assert.AreEqual(TdsVersions.Tds74, TdsVersions.ClampTo74(TdsVersions.Tds74));
			Assert.AreEqual(TdsVersions.Tds73B, TdsVersions.ClampTo74(TdsVersions.Tds73B));
			Assert.AreEqual(0u, TdsVersions.ClampTo74(0));
		}
	}
}
