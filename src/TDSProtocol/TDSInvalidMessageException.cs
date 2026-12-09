using System;

namespace TDSProtocol
{
	public class TDSInvalidMessageException : Exception
	{
		public TDSMessageType MessageType { get; }

		public byte[] Payload { get; }

		public TDSInvalidMessageException(string message,
		                                  TDSMessageType type,
		                                  byte[]? payload,
		                                  Exception? innerException = null) : base(message, innerException)
		{
			MessageType = type;
			Payload = payload == null ? Array.Empty<byte>() : (byte[])payload.Clone();
		}

		public string PayloadFormatted => Payload.FormatAsHex()!;
	}
}
