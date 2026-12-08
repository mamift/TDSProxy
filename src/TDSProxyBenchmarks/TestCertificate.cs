using System;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TDSProxyBenchmarks
{
	/// <summary>
	/// Creates the short-lived self-signed certificate used by both the proxy's client leg and the SQL
	/// Server container. The subject alternative names cover loopback, which is how the benchmark host
	/// and the benchmark client reach their peers.
	/// </summary>
	internal static class TestCertificate
	{
		public static X509Certificate2 CreateServerCertificate()
		{
			using var key = RSA.Create(2048);
			var request = new CertificateRequest("CN=tdsproxy-benchmark", key, HashAlgorithmName.SHA256,
				RSASignaturePadding.Pkcs1);
			request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
			request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
			request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection {new Oid("1.3.6.1.5.5.7.3.1")}, false));
			request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
			var alternativeNames = new SubjectAlternativeNameBuilder();
			alternativeNames.AddDnsName("localhost");
			alternativeNames.AddDnsName("tdsproxy.benchmark");
			alternativeNames.AddIpAddress(IPAddress.Loopback);
			request.CertificateExtensions.Add(alternativeNames.Build());

			var now = DateTimeOffset.UtcNow;
			using var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(2));
			// Reload through PKCS#12 so the private key is owned by the certificate rather than the
			// RSA instance that created it. EphemeralKeySet is not supported on macOS.
			return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null,
				X509KeyStorageFlags.Exportable);
		}
	}
}
