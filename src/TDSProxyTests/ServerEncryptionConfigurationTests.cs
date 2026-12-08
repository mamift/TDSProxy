using System;
using System.Configuration;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using TDSProxy.Configuration;

namespace TDSProxyTests
{
	[TestClass]
	public class ServerEncryptionConfigurationTests
	{
		[TestMethod]
		public void TestServerEncryptionSettingsRoundTrip()
		{
			var configPath = Path.Combine(Path.GetTempPath(), "tdsproxy-" + Guid.NewGuid().ToString("N") + ".config");
			try
			{
				File.WriteAllText(configPath, @"<?xml version=""1.0"" encoding=""utf-8""?>
<configuration>
	<configSections>
		<section name=""tdsProxy"" type=""TDSProxy.Configuration.TdsProxySection,TDSProxy"" allowDefinition=""Everywhere""/>
	</configSections>
	<tdsProxy xmlns=""http://schemas.techsoftinc.com/TDSProxy/1.0"">
		<listeners>
			<add name=""strict"" listenOnPort=""1433"" forwardToHost=""db3"" forwardToPort=""1433"" sslCertStoreName=""Root"" sslCertStoreLocation=""CurrentUser"" sslCertSubjectThumbprint=""00"" serverEncryption=""strict"" serverTrustCertificate=""true"" serverHostNameInCertificate=""sql2025.test"" requireClientTds8=""true"">
				<authenticators>
					<add name=""test"" dll=""test.dll"" class=""Test.Authenticator""/>
				</authenticators>
			</add>
			<add name=""plain"" listenOnPort=""1434"" forwardToHost=""db3"" forwardToPort=""1433"" sslCertStoreName=""Root"" sslCertStoreLocation=""CurrentUser"" sslCertSubjectThumbprint=""00"">
				<authenticators>
					<add name=""test"" dll=""test.dll"" class=""Test.Authenticator""/>
				</authenticators>
			</add>
		</listeners>
	</tdsProxy>
</configuration>");

				var fileMap = new ExeConfigurationFileMap {ExeConfigFilename = configPath};
				var configuration = ConfigurationManager.OpenMappedExeConfiguration(fileMap, ConfigurationUserLevel.None);
				var section = (TdsProxySection)configuration.GetSection("tdsProxy");
				Assert.IsNotNull(section);

				var strict = section.Listeners[0];
				Assert.AreEqual("strict", strict.Name);
				Assert.AreEqual(ServerEncryptionMode.Strict, strict.ServerEncryption);
				Assert.IsTrue(strict.ServerTrustCertificate);
				Assert.AreEqual("sql2025.test", strict.ServerHostNameInCertificate);
				Assert.IsTrue(strict.RequireClientTds8);

				var plain = section.Listeners[1];
				Assert.AreEqual("plain", plain.Name);
				Assert.AreEqual(ServerEncryptionMode.Optional, plain.ServerEncryption);
				Assert.IsFalse(plain.ServerTrustCertificate);
				Assert.IsTrue(string.IsNullOrEmpty(plain.ServerHostNameInCertificate));
				Assert.IsFalse(plain.RequireClientTds8);
			}
			finally
			{
				File.Delete(configPath);
			}
		}
	}
}
