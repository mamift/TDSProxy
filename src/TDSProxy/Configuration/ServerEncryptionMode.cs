namespace TDSProxy.Configuration
{
	/// <summary>
	/// How the proxy should protect its own connection to the upstream SQL Server (the "server leg").
	/// </summary>
	public enum ServerEncryptionMode
	{
		/// <summary>Plaintext TDS 7.x, exactly as the proxy has always behaved.</summary>
		Optional = 0,

		/// <summary>
		/// TDS 7.x with TLS negotiated through PRELOGIN. The connection is dropped when the server does
		/// not agree to encrypt.
		/// </summary>
		Mandatory = 1,

		/// <summary>
		/// TDS 8.0 "strict": TLS is established before PRELOGIN, with ALPN <c>tds/8.0</c>.
		/// </summary>
		Strict = 2
	}
}
