using System;
using System.Configuration;

namespace TDSProxy.Configuration
{
	public class AuthenticatorElement : ConfigurationElement
	{
		[ConfigurationProperty("name", IsKey = true, IsRequired = true)]
		public string Name
		{
			get => (string)base["name"];
			set => base["name"] = value;
		}

		[ConfigurationProperty("dll", IsRequired = true)]
		public string Dll
		{
			get => (string)base["dll"];
			set => base["dll"] = value;
		}

		[ConfigurationProperty("class", IsRequired = true)]
		public string Class
		{
			get => (string)base["class"];
			set => base["class"] = value;
		}
	}
}
