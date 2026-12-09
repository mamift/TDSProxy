using System.Threading.Tasks;
using Microsoft.Data.SqlClient;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using TDSProxy.Configuration;

namespace TDSProxyTests
{
	/// <summary>
	/// TDS 7.x tests against SQL Server 2022 with Force Encryption = Yes. Unlike the regression suite,
	/// this server refuses plaintext connections and answers PRELOGIN ENCRYPTION = Required, so the
	/// mandatory server leg has to satisfy a server that insists on TLS rather than one that merely
	/// accepts the client's request. The container is started once per class.
	/// </summary>
	[TestClass]
	public class SqlServer2022ForceEncryptionTests
	{
		private const string SqlServerImage = "mcr.microsoft.com/mssql/server:2022-latest";

		// Assigned by ClassInitialize before any test runs; null only if the class failed to initialize.
		private static SqlServerIntegrationHarness _harness = null!;

		[ClassInitialize]
		public static async Task ClassInitialize(TestContext testContext)
		{
			_harness = await SqlServerIntegrationHarness.StartAsync("force-encryption", SqlServerImage, forceEncryption: true);
		}

		[ClassCleanup]
		public static async Task ClassCleanup()
		{
			if (_harness != null)
				await _harness.DisposeAsync();
		}

		[TestMethod]
		public async Task TestTds7MandatoryClientThroughForcedServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Mandatory, SqlConnectionEncryptOption.Mandatory);
		}

		[TestMethod]
		public async Task TestOdbcTds7MandatoryClientThroughForcedServerLeg()
		{
			await _harness.AssertOdbcLoginAsync(ServerEncryptionMode.Mandatory, "m");
		}

		[TestMethod]
		public async Task TestPlaintextServerLegIsRejectedByForceEncryption()
		{
			await Assert.ThrowsExactlyAsync<SqlException>(() =>
				_harness.AssertLoginAsync(ServerEncryptionMode.Optional, SqlConnectionEncryptOption.Optional));
		}
	}
}
