using System;

namespace TDSProtocol
{
	public class TDSInvalidPacketException : Exception
	{
		public byte[] PacketData { get; }

		public TDSInvalidPacketException(string message, byte[]? packetData, int packetDataLength) : base(message)
		{
			PacketData = new byte[packetDataLength];
			if (packetDataLength > 0)
				Buffer.BlockCopy(packetData, 0, PacketData, 0, packetDataLength);
		}

		public string PacketDataFormatted => PacketData.FormatAsHex()!;
	}
}
