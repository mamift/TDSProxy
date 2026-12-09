using System;
using System.Collections.Generic;
using System.Configuration;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace TDSProxy.Configuration
{
	public class AuthenticatorCollection : ConfigurationElementCollection
	{
		public AuthenticatorElement this[int index]
		{
			get => (AuthenticatorElement)BaseGet(index);
			set
			{
				if (null != BaseGet(index)) BaseRemoveAt(index);
				BaseAdd(index, value);
			}
		}

		public void Add(AuthenticatorElement element)
		{
			BaseAdd(element);
		}

		protected override ConfigurationElement CreateNewElement() => new AuthenticatorElement();

		protected override object GetElementKey(ConfigurationElement element) => ((AuthenticatorElement)element).Name;
	}
}
