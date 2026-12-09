using System;
using System.Net;

namespace TDSProxy.Authentication
{
	public interface IAuthenticator
	{
		AuthenticationResult Authenticate(IPAddress clientEP, string? username, string? password, string? database);
	}
}
