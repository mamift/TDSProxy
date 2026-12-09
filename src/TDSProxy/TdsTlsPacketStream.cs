using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using TDSProtocol;

namespace TDSProxy
{
	/// <summary>
	/// Stream shim used for the TLS handshake of a TDS 7.x connection, where every TLS record is
	/// tunnelled inside TDS packets. On the client leg the proxy is the TLS server: handshake records
	/// arrive in PRELOGIN packets and go back in TabularResult packets. On the server leg it is the TLS
	/// client and the directions are reversed.
	/// </summary>
	/// <remarks>
	/// <see cref="Wrapping"/> is only enabled while the handshake runs. Afterwards the stream is a plain
	/// pass-through, because the <see cref="System.Net.Security.SslStream"/> layered over it then carries
	/// ordinary TDS payloads which must not be wrapped a second time.
	/// </remarks>
	sealed class TdsTlsPacketStream : Stream
	{
		#region Log4Net
		static readonly log4net.ILog log = log4net.LogManager.GetLogger(System.Reflection.MethodBase.GetCurrentMethod().DeclaringType);
		#endregion

		// ReSharper disable once MemberCanBePrivate.Global -- evaluated lazily after command-line parsing
		static readonly bool VerboseLogging = TDSProxyService.VerboseLoggingInWrapper;

		readonly Stream _innerStream;
		readonly TDSMessageType _writeMessageType;
		readonly ushort _packetLength;
		readonly ushort _spid;
		readonly string _peer;

		byte[] _pendingPayload;
		int _pendingOffset;

		public TdsTlsPacketStream(Stream innerStream,
		                          TDSMessageType writeMessageType,
		                          ushort packetLength,
		                          ushort spid,
		                          string peer)
		{
			_innerStream = innerStream ?? throw new ArgumentNullException(nameof(innerStream));
			_writeMessageType = writeMessageType;
			_packetLength = packetLength;
			_spid = spid;
			_peer = peer;
		}

		/// <summary>
		/// When true, writes are wrapped in TDS packets of <c>writeMessageType</c> and reads unwrap the
		/// other side's TDS packets. Must only be set while the TLS handshake is running.
		/// </summary>
		public bool Wrapping { get; set; }

		// NOTE: no BeginRead/BeginWrite/EndRead/EndWrite overrides. Stream's built-in APM bridge
		// (TaskToApm) wraps our ReadAsync/WriteAsync implementations, which is what SslStream uses
		// anyway. The hand-rolled IAsyncResult that used to live here relied on
		// Task's IAsyncResult.AsyncWaitHandle, which throws NotSupportedException on modern .NET.

		public override bool CanRead => _innerStream.CanRead;

		public override bool CanSeek => false;

		public override bool CanTimeout => _innerStream.CanTimeout;

		public override bool CanWrite => _innerStream.CanWrite;

		protected override void Dispose(bool disposing)
		{
			try
			{
				if (disposing)
					_innerStream.Close();
			}
			finally
			{
				base.Dispose(disposing);
			}
		}

		public override void Flush()
		{
			_innerStream.Flush();
		}

		public override Task FlushAsync(CancellationToken cancellationToken)
		{
			return _innerStream.FlushAsync(cancellationToken);
		}

		public override long Length => throw new NotSupportedException("Seek is not supported");

		public override long Position
		{
			get => throw new NotSupportedException("Seek is not supported");
			set => throw new NotSupportedException("Seek is not supported");
		}

		public override int Read(byte[] buffer, int offset, int count)
		{
			if (VerboseLogging)
				log.Debug("Wrapper Read called");
			return ReadAsync(buffer, offset, count).GetAwaiter().GetResult();
		}

		public override async Task<int> ReadAsync(byte[] buffer,
		                                          int offset,
		                                          int count,
		                                          CancellationToken cancellationToken)
		{
			if (VerboseLogging)
				log.Debug("Wrapper ReadAsync called");

			if (!Wrapping)
			{
				if (null != _pendingPayload)
				{
					log.WarnFormat("Discarding {0} of {1} bytes from unconsumed wrapper from {2}",
					               _pendingPayload.Length,
					               _pendingPayload.Length - _pendingOffset,
					               _peer);
					_pendingPayload = null;
					_pendingOffset = 0;
				}

				var underlyingBytes =
					await _innerStream.ReadAsync(buffer, offset, count, cancellationToken).ConfigureAwait(false);
				if (VerboseLogging)
					log.DebugFormat("Returning {0} bytes (requested {1}) from {2} in non-wrapped mode",
					                underlyingBytes,
					                count,
					                _peer);
				return underlyingBytes;
			}

			if (count == 0)
				return 0;

			// Did we have payload from a previous wrapper left over?
			if (null != _pendingPayload)
			{
				var returnCount = Math.Min(count, _pendingPayload.Length - _pendingOffset);
				Buffer.BlockCopy(_pendingPayload, _pendingOffset, buffer, offset, returnCount);
				_pendingOffset += returnCount;
				if (_pendingOffset >= _pendingPayload.Length)
				{
					_pendingPayload = null;
					_pendingOffset = 0;
				}

				if (VerboseLogging)
					log.DebugFormat("Returning {0} bytes from buffer (caller requested {1}), peer = {2}",
					                returnCount,
					                count,
					                _peer);
				return returnCount;
			}

			// No saved bytes; read a new wrapper. Peek at it first: non-TDS data is passed through so
			// that a peer which skips the tunnelling altogether still gets a clean handshake attempt.
			var peekBuf = new byte[1];
			if (VerboseLogging)
				log.DebugFormat("Peeking for a TDS-wrapped SSL packet from {0}", _peer);
			var byteCount = await _innerStream.ReadAsync(peekBuf, 0, 1, cancellationToken).ConfigureAwait(false);
			if (byteCount == 0)
				return 0;

			if (TDSMessageType.PreLogin == (TDSMessageType)peekBuf[0] ||
			    TDSMessageType.TabularResult == (TDSMessageType)peekBuf[0])
			{
				if (VerboseLogging)
					log.DebugFormat("Reading TDS-wrapped SSL packet from {0}", _peer);
				// Use the actual first packet type: TDS 8.0 servers answer client-leg handshakes with
				// TabularResult packets, while 7.x clients send PRELOGIN packets, and a single TLS record
				// may span several packets of that type.
				var packets = await TDSPacket
				                    .ReadAsync((TDSMessageType)peekBuf[0], _innerStream, cancellationToken)
				                    .ConfigureAwait(false);
				var payload = CombinePayloads(packets);
				if (VerboseLogging)
					log.DebugFormat("Got {0} bytes of SSL payload from {1}", payload.Length, _peer);

				var unwrappedCount = Math.Min(payload.Length, count);
				Buffer.BlockCopy(payload, 0, buffer, offset, unwrappedCount);
				if (payload.Length > count)
				{
					_pendingPayload = payload;
					_pendingOffset = count;
				}

				if (VerboseLogging)
					log.DebugFormat(
						"Returning {0} bytes from unwrapped data of {1} bytes (caller requested {2}), peer = {3}",
						unwrappedCount,
						payload.Length,
						count,
						_peer);
				return unwrappedCount;
			}

			buffer[offset] = peekBuf[0];
			// The peer has switched from TDS-wrapped records to raw TLS. TDS 7.x clients tunnel only the
			// handshake, and they stop wrapping right after sending their own Finished; ODBC 18.7 then
			// immediately sends its Finished and LOGIN7 as raw TLS records. Mirror that switch for our
			// writes: post-handshake records such as a TLS 1.3 session ticket would otherwise still be
			// wrapped in a TDS packet, and the peer would parse the packet header as a TLS record.
			if (Wrapping)
			{
				Wrapping = false;
				if (VerboseLogging)
					log.DebugFormat("Peer {0} sent a non-wrapper packet; switching to raw TLS records", _peer);
			}

			if (count == 1)
			{
				if (VerboseLogging)
					log.DebugFormat("Returning 1 byte after peek showed non-TDS packet (caller requested 1), peer = {0}",
					                _peer);
				return 1;
			}

			byteCount = await _innerStream
			                  .ReadAsync(buffer, offset + 1, count - 1, cancellationToken)
			                  .ConfigureAwait(false);
			if (VerboseLogging)
				log.DebugFormat("Returning {0} bytes from network after peek showed non-TDS packet (caller requested {1}), peer = {2}",
				                byteCount + 1,
				                count,
				                _peer);
			return byteCount + 1;
		}

		private static byte[] CombinePayloads(IEnumerable<TDSPacket> packets)
		{
			var packetList = packets as List<TDSPacket> ?? packets.ToList();
			var payload = new byte[packetList.Sum(p => p.Payload.Length)];
			var offset = 0;
			foreach (var packet in packetList)
			{
				Buffer.BlockCopy(packet.Payload, 0, payload, offset, packet.Payload.Length);
				offset += packet.Payload.Length;
			}

			return payload;
		}

		public override int ReadTimeout
		{
			get => _innerStream.ReadTimeout;
			set => _innerStream.ReadTimeout = value;
		}

		public override long Seek(long offset, SeekOrigin origin)
		{
			throw new NotSupportedException("Seek is not supported");
		}

		public override void SetLength(long value)
		{
			throw new NotSupportedException("Seek is not supported");
		}

		public override void Write(byte[] buffer, int offset, int count)
		{
			if (VerboseLogging)
				log.Debug("Wrapper Write called");
			WriteAsync(buffer, offset, count).GetAwaiter().GetResult();
		}

		public override async Task WriteAsync(byte[] buffer,
		                                      int offset,
		                                      int count,
		                                      CancellationToken cancellationToken)
		{
			if (VerboseLogging)
				log.Debug("Wrapper WriteAsync called");
			if (!Wrapping)
			{
				await _innerStream.WriteAsync(buffer, offset, count, cancellationToken).ConfigureAwait(false);
				return;
			}

			var sslBuffer = new byte[count];
			Buffer.BlockCopy(buffer, offset, sslBuffer, 0, count);
			var msg = new TDSPreLoginMessage {SslPayload = sslBuffer};
			await msg
			      .WriteAsPacketsAsync(_innerStream,
			                           _packetLength,
			                           _spid,
			                           overrideMessageType: _writeMessageType,
			                           cancellationToken: cancellationToken)
			      .ConfigureAwait(false);
		}

		public override int WriteTimeout
		{
			get => _innerStream.WriteTimeout;
			set => _innerStream.WriteTimeout = value;
		}
	}
}
