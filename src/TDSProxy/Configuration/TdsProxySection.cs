using System;
using System.ComponentModel;
using System.Configuration;

namespace TDSProxy.Configuration
{
	public class TdsProxySection : ConfigurationSection
	{
		[Browsable(false)]
		[EditorBrowsable(EditorBrowsableState.Never)]
		[ConfigurationProperty("xmlns")]
		public string Xmlns
		{
			get => (string)base["xmlns"];
			set => base["xmlns"] = value;
		}

		[ConfigurationProperty("listeners", IsDefaultCollection = true, IsRequired = true)]
		[ConfigurationCollection(typeof(ListenerCollection))]
		public ListenerCollection Listeners => (ListenerCollection)base["listeners"];
	}
}
