using System.Threading.Tasks;
using Microsoft.Data.SqlClient;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using TDSProxy.Configuration;

namespace TDSProxyTests
{
	/// <summary>
	/// End-to-end tests against SQL Server 2025, which speaks TDS 8.0 strict encryption. The container
	/// and certificate are started once per class and disposed in <see cref="ClassCleanup"/>.
	/// </summary>
	[TestClass]
	public class SqlServer2025IntegrationTests
	{
		private const string SqlServerImage = "mcr.microsoft.com/mssql/server:2025-CU11-ubuntu-24.04";

		// Assigned by ClassInitialize before any test runs; null only if the class failed to initialize.
		private static SqlServerIntegrationHarness _harness = null!;

		[ClassInitialize]
		public static async Task ClassInitialize(TestContext testContext)
		{
			_harness = await SqlServerIntegrationHarness.StartAsync("integration", SqlServerImage);
		}

		[ClassCleanup]
		public static async Task ClassCleanup()
		{
			if (_harness != null)
				await _harness.DisposeAsync();
		}

		[TestMethod]
		public async Task TestStrictClientThroughStrictServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Strict, SqlConnectionEncryptOption.Strict);
		}

		[TestMethod]
		public async Task TestStrictClientThroughPlaintextServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Optional, SqlConnectionEncryptOption.Strict);
		}

		[TestMethod]
		public async Task TestMarsThroughStrictServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Strict, SqlConnectionEncryptOption.Strict,
				multipleActiveResultSets: true);
		}

		[TestMethod]
		public async Task TestTds7ClientThroughMandatoryServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Mandatory, SqlConnectionEncryptOption.Mandatory);
		}

		[TestMethod]
		public async Task TestOdbcTds7ClientThroughMandatoryServerLeg()
		{
			await _harness.AssertOdbcLoginAsync(ServerEncryptionMode.Mandatory, "m");
		}

		[TestMethod]
		public async Task TestOdbcStrictClientThroughStrictServerLeg()
		{
			await _harness.AssertOdbcLoginAsync(ServerEncryptionMode.Strict, "s");
		}

		[TestMethod]
		public async Task TestOdbcStrictClientThroughPlaintextServerLeg()
		{
			await _harness.AssertOdbcLoginAsync(ServerEncryptionMode.Optional, "s");
		}

		[TestMethod]
		public async Task TestStrictClientSatisfiesRequireClientTds8()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Optional, SqlConnectionEncryptOption.Strict,
				requireClientTds8: true);
		}

		[TestMethod]
		public async Task TestTds7ClientIsRejectedWhenTds8IsRequired()
		{
			await Assert.ThrowsExactlyAsync<SqlException>(() =>
				_harness.AssertLoginAsync(ServerEncryptionMode.Optional, SqlConnectionEncryptOption.Optional,
					requireClientTds8: true));
		}
	}
}
