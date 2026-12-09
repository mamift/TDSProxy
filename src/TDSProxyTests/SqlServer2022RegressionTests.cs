using System.Threading.Tasks;
using Microsoft.Data.SqlClient;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using TDSProxy.Configuration;

namespace TDSProxyTests
{
	/// <summary>
	/// TDS 7.x regression pass against SQL Server 2022, which has no TDS 8.0 strict mode but behaves
	/// like the pre-2025 servers the proxy has always supported. The container is configured with a
	/// certificate so the mandatory server leg can negotiate TLS, but without forcing encryption, so
	/// the plaintext server leg is exercised too.
	/// </summary>
	[TestClass]
	public class SqlServer2022RegressionTests
	{
		private const string SqlServerImage = "mcr.microsoft.com/mssql/server:2022-latest";

		// Assigned by ClassInitialize before any test runs; null only if the class failed to initialize.
		private static SqlServerIntegrationHarness _harness = null!;

		[ClassInitialize]
		public static async Task ClassInitialize(TestContext testContext)
		{
			_harness = await SqlServerIntegrationHarness.StartAsync("regression", SqlServerImage);
		}

		[ClassCleanup]
		public static async Task ClassCleanup()
		{
			if (_harness != null)
				await _harness.DisposeAsync();
		}

		[TestMethod]
		public async Task TestTds7OptionalClientThroughPlaintextServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Optional, SqlConnectionEncryptOption.Optional);
		}

		[TestMethod]
		public async Task TestTds7MandatoryClientThroughPlaintextServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Optional, SqlConnectionEncryptOption.Mandatory);
		}

		[TestMethod]
		public async Task TestTds7MandatoryClientThroughMandatoryServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Mandatory, SqlConnectionEncryptOption.Mandatory);
		}

		[TestMethod]
		public async Task TestOdbcTds7MandatoryClientThroughMandatoryServerLeg()
		{
			await _harness.AssertOdbcLoginAsync(ServerEncryptionMode.Mandatory, "m");
		}

		[TestMethod]
		public async Task TestStrictClientThroughPlaintextServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Optional, SqlConnectionEncryptOption.Strict);
		}

		[TestMethod]
		public async Task TestMarsThroughMandatoryServerLeg()
		{
			await _harness.AssertLoginAsync(ServerEncryptionMode.Mandatory, SqlConnectionEncryptOption.Mandatory,
				multipleActiveResultSets: true);
		}
	}
}
