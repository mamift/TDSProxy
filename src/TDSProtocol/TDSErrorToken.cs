using System;

namespace TDSProtocol
{
	public class TDSErrorToken : TDSMessageToken
	{
		public TDSErrorToken(TDSTokenStreamMessage owningMessage) : base(owningMessage) { }

		public override TDSTokenType TokenId => TDSTokenType.Error;
	}
}
