using System;

namespace TDSProtocol
{
	public class TDSTabularDataMessage : TDSTokenStreamMessage
	{
		public override TDSMessageType MessageType => TDSMessageType.TabularResult;
	}
}
