using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using Serilog;
using TDSProtocol;
using TDSProxy.Authentication;
using TDSProxy.Configuration;

namespace TDSProxy
{
	class TDSConnection : IDisposable
	{
		static readonly ILogger log = Log.ForContext<TDSConnection>();

		// TODO: log (local and)? inside EP(s)

		private static readonly bool VerboseLogging = TDSProxyService.VerboseLogging;

		private const ushort MinimumPacketLimit = 512;

		// ALPN protocol id for TDS 8.0 "strict" (TLS before PRELOGIN). See MS-TDS Standards Assignments.
		private const string Tds80ApplicationProtocol = "tds/8.0";

		internal static int TotalConnections;
		internal static int ActiveConnectionCount;
		internal static int UnclosedCollections;

		readonly TDSProxyService _service;
		readonly TDSListener _listener;
		readonly TcpClient _outsideClient;
		readonly NetworkStream _outsideStream;

		// NOTE: both are created by the selected handshake path rather than in the constructor: the TDS 7.x
		// path layers the SslStream over the packet-wrapping adapter, while the TDS 8.0 strict path wraps
		// the raw stream directly because TLS runs before any TDS message.
		TdsTlsPacketStream? _outsideAdapter;
		SslStream? _outsideSSL;
		readonly IPEndPoint _outsideEP;
		readonly TcpClient _insideClient;
		readonly NetworkStream _insideStream;

		// Server-leg TLS. Strict mode creates this before PRELOGIN; mandatory mode creates it after the
		// PRELOGIN response, on top of a second packet-wrapping adapter.
		TdsTlsPacketStream? _insideAdapter;
		SslStream? _insideSSL;
		readonly IPEndPoint _insideEP;

		// ReSharper disable once NotAccessedField.Local -- needed to prevent premature collection
		readonly Task _processingTask;

		TDSPreLoginMessage.EncryptionEnum _encryptionSettingForClient;
		bool _isStrictClient;
		ushort _spid;
		ushort _packetLength = 4096;
		uint _clientTdsVersion;
		uint _serverSoftwareVersion;

		enum StateEnum
		{
			PreLogin,
			SslHandshake,
			Login,
			Connected,
			Closed
		}

		StateEnum _state = StateEnum.PreLogin;

		// Connection metadata for the open/close log lines: when the client arrived, whether it ever
		// got past LOGIN7, and a monotonic stopwatch so the reported lifetime survives wall-clock jumps.
		readonly DateTime _openedUtc = DateTime.UtcNow;
		readonly Stopwatch _lifetime = Stopwatch.StartNew();

		/// <summary>The stream carrying TDS to and from SQL Server; TLS when the server leg is encrypted.</summary>
		private Stream InsideTdsStream => (Stream?)_insideSSL ?? _insideStream;

		/// <summary>
		/// The client-leg TLS stream. Only call this after the handshake has decided to encrypt the
		/// client leg: a null means the state machine reached a TLS-only path without creating the
		/// stream, which is a bug worth failing loudly rather than dereferencing.
		/// </summary>
		private SslStream ClientTlsStream => _outsideSSL
		                                     ?? throw new InvalidOperationException("The client-leg TLS stream has not been created.");

		public TDSConnection(TDSProxyService service,
		                     TDSListener listener,
		                     TcpClient outsideClient,
		                     IPEndPoint insideEndPoint)
		{
			Interlocked.Increment(ref TotalConnections);
			Interlocked.Increment(ref ActiveConnectionCount);

			_service = service;
			service.Stopping +=
				service_Stopping; // Beneficially, this keeps this instance alive too. We unbind when we close the connection.

			_listener = listener;

			// Ensure Nagle algorithm is used. We're SSL-offloading which changes packet size, so the remote ends' assumptions
			// about optimum packet size won't apply to us. We will, however, flush the SSL stream at the ends of message units
			// forward from inside to outside, because it seems ODBC and OLEDB clients assume their SSL layer will deliver them
			// complete packets. Gross!
			outsideClient.NoDelay = false;

			_outsideEP = outsideClient.Client.RemoteEndPoint as IPEndPoint
			            ?? throw new InvalidOperationException("The accepted client socket has no remote endpoint.");
			_outsideClient = outsideClient;
			_outsideStream = outsideClient.GetStream();
			// TLS objects are created once the first byte tells us whether this is a TDS 7.x client
			// (PRELOGIN first, TLS tunnelled afterwards) or a TDS 8.0 strict client (TLS first).

			_insideEP = insideEndPoint;
			_insideClient = new TcpClient(_insideEP.AddressFamily) {NoDelay = false};
			_insideClient.Connect(insideEndPoint);
			_insideStream = _insideClient.GetStream();

			_processingTask = ProcessConnection();
		}

		~TDSConnection()
		{
			if (_state != StateEnum.Closed)
			{
				Interlocked.Increment(ref UnclosedCollections);
				Interlocked.Decrement(ref ActiveConnectionCount);
			}
		}

		private void service_Stopping(object? sender, EventArgs e)
		{
			if (VerboseLogging)
				log.Debug("Closing connection to {OutsideEndpoint} due to service shutdown", _outsideEP);
			Close();
		}

		// ReSharper disable once MemberCanBePrivate.Global
		public void Close()
		{
			((IDisposable)this).Dispose();
		}

		void IDisposable.Dispose()
		{
			if (_state != StateEnum.Closed)
			{
				//Log this at Info level so we can see disconnects. Pair the open line with the close line:
				//same endpoints, plus the total time the client spent connected.
				log.Information("Connection from {RemoteEndPoint} to {TargetName} closed after {LifetimeMs:F0} ms (was {FinalState}); it had been forwarding from {OutsideEndpoint} to {InsideEndpoint}",
					_outsideEP, _listener.Name, _lifetime.Elapsed.TotalMilliseconds, _state, _outsideEP, _insideEP);
				Interlocked.Decrement(ref ActiveConnectionCount);
				_state = StateEnum.Closed;
				_service.Stopping -=
					service_Stopping; // NOTE: VERY IMPORTANT, DO NOT REMOVE - this prevents memory leaks
				try
				{
					_insideSSL?.Close();
				}
				catch (Exception)
				{
					log.Error("Error closing inbound SSL stream for connection from {OutsideEndpoint}", _outsideEP);
				}

				try
				{
					_insideAdapter?.Close();
				}
				catch (Exception)
				{
					log.Error("Error closing inbound SSL adapter for connection from {OutsideEndpoint}", _outsideEP);
				}

				try
				{
					_insideStream.Close();
				}
				catch (Exception)
				{
					log.Error("Error closing inside stream for connection from {OutsideEndpoint}", _outsideEP);
				}

				try
				{
					_outsideSSL?.Close();
				}
				catch (Exception)
				{
					log.Error("Error closing outbound SSL stream for connection from {OutsideEndpoint}", _outsideEP);
				}

				try
				{
					_outsideAdapter?.Close();
				}
				catch (Exception)
				{
					log.Error("Error closing SSL adapter for connection from {OutsideEndpoint}", _outsideEP);
				}

				try
				{
					// Close the outside socket too: a connection rejected before any TLS object exists
					// (for example by requireClientTds8) would otherwise leave the client waiting forever.
					_outsideClient.Close();
				}
				catch (Exception)
				{
					log.Error("Error closing outside client for connection from {OutsideEndpoint}", _outsideEP);
				}
			}
		}

		private async Task ProcessConnection()
		{
			try
			{
				if (!await StartClientHandshake().ConfigureAwait(false))
					return;

				var preLoginFromClient = await ReadPreLoginFromClient().ConfigureAwait(false);
				if (null == preLoginFromClient)
					return;
				log.Debug("Received PreLogin message from {OutsideEndpoint}, will forward to {InsideEndpoint}", _outsideEP, _insideEP);

				// A strict server leg has to be encrypted before the first TDS message goes out; the
				// mandatory leg starts its TLS handshake after the PRELOGIN response, further below.
				if (!await StartServerTransportAsync().ConfigureAwait(false))
					return;

				await ProcessAndForwardPreLogin(preLoginFromClient).ConfigureAwait(false);

				var preLoginResponse = await ReadPreLoginResponseFromServer().ConfigureAwait(false);
				if (null == preLoginResponse)
				{
					log.Warning("Bad response from prelogin for {OutsideEndpoint} from {InsideEndpoint}.\r\n{ReceivedPayload}\r\n{Payload}", _outsideEP, _insideEP, preLoginFromClient.DumpReceivedPayload(), preLoginFromClient.DumpPayload());
					return;
				}

				log.Debug("Received PreLogin response for {OutsideEndpoint} from {InsideEndpoint}", _outsideEP, _insideEP);

				await ProcessAndForwardPreLoginResponse(preLoginResponse).ConfigureAwait(false);

				// A strict client's TLS session already exists; otherwise the 7.x tunnelled handshake runs now.
				// A mandatory server leg starts its own tunnelled handshake at the same time: the server waits
				// for our ClientHello while the client waits for our ServerHello, so they must not be serialised.
				var clientHandshake = _isStrictClient
					                      ? Task.FromResult(true)
					                      : StartTunnelledClientTlsHandshakeAsync();
				var serverHandshake = _listener.ServerEncryption == ServerEncryptionMode.Mandatory
					                      ? StartTunnelledServerTlsHandshakeAsync()
					                      : Task.FromResult(true);

				await Task.WhenAll(clientHandshake, serverHandshake).ConfigureAwait(false);
				if (!clientHandshake.Result || !serverHandshake.Result)
				{
					log.Debug("TLS handshake failed for {OutsideEndpoint}; dropping connection", _outsideEP);
					return;
				}

				if (!TDSProxyService.SkipLoginProcessing)
				{
					_state = StateEnum.Login;

					// NOTE: HashAlgorithm/HashStrength/CipherAlgorithm/CipherStrength on SslStream are
					// obsolete on modern .NET; the negotiated cipher suite describes the whole combination.
					log.Debug("Established {SslProtocol} session using cipher suite {NegotiatedCipherSuite} with {OutsideEndpoint}", _outsideSSL!.SslProtocol, _outsideSSL!.NegotiatedCipherSuite, _outsideEP);

					var login7 = await ReadLogin7FromClient().ConfigureAwait(false);
					if (null == login7)
						return;
					log.Debug("Received Login7 message from {OutsideEndpoint} with user '{UserName}' and database '{Database}'", _outsideEP, login7.UserName, login7.Database);

					if (string.Equals(login7.UserName, "sa", StringComparison.OrdinalIgnoreCase))
					{
						log.Information("Quick exit on 'sa' attempt. Login denied for remote client {OutsideEndpoint}.", _outsideEP);
						return;
					}

					AuthenticationResult? authResult = null;
					foreach (var lazyA in _listener.Authenticators)
					{
						authResult = lazyA.Value.Authenticate(_outsideEP.Address,
						                                          login7.UserName,
						                                          login7.Password,
						                                          login7.Database);
						if (authResult?.AllowConnection == true) break;
					}

					if (authResult is not {AllowConnection: true})
					{
						log.Information("Authentication failed for user '{UserName}', database '{Database}' for remote client {OutsideEndpoint}", login7.UserName, login7.Database, _outsideEP);
						await SendLogin7DeniedResponse("Username or password incorrect.").ConfigureAwait(false);
						return;
					}

					log.Information("Authentication successful for user '{UserName}', database '{Database}' for remote client {OutsideEndpoint}; connecting to {InsideEndpoint}, db '{ConnectToDatabase}' as user '{ConnectAsUser}'", login7.UserName, login7.Database, _outsideEP, _insideEP, authResult.ConnectToDatabase, authResult.ConnectAsUser);

					await ProcessAndForwardLogin7(login7, authResult).ConfigureAwait(false);
					if (!await ReadAndProcessLogin7Response().ConfigureAwait(false))
						return;
				}
				else if (_encryptionSettingForClient == TDSPreLoginMessage.EncryptionEnum.Off)
				{
					// Encryption "Off" still means client will send Login7 message SSL-encrypted,
					// so we have to decrypt that before dumb-proxying the non-SSL outside stream
					var login7 = await ReadLogin7FromClient().ConfigureAwait(false);
					if (null == login7)
						return;

					log.Debug("Received SSL-encrypted Login7 message from {OutsideEndpoint}, forwarding unencrypted to {InsideEndpoint}", _outsideEP, _insideEP);

					await login7.WriteAsPacketsAsync(InsideTdsStream, _packetLength, _spid);
				}

				log.Debug("Connection with {OutsideEndpoint} forwarding to {InsideEndpoint} without further interpretation", _outsideEP, _insideEP);

				await Connected().ConfigureAwait(false);
			}
			catch (Exception)
			{
				log.Error("Error processing connection for client {OutsideEndpoint}, server {InsideEndpoint}", _outsideEP, _insideEP);
			}
			finally
			{
				Close();
			}
		}

		/// <summary>
		/// Decides how the client- and proxy-side encryption is established by looking at the first byte the
		/// client sends, without consuming it. TDS 8.0 (SQL Server 2022 "strict" and SQL Server 2025) puts a
		/// TLS ClientHello in front of everything, so the very first byte is a TLS handshake record type
		/// (0x16). TDS 7.x clients send a PRELOGIN packet type (0x12) instead and tunnel TLS afterwards.
		/// </summary>
		/// <returns>False when the connection has already been rejected or abandoned.</returns>
		private async Task<bool> StartClientHandshake()
		{
			// Let's give them 10 seconds to send their info.
			var cts = new CancellationTokenSource(10_000);

			try
			{
				using (cts.Token.Register(() => _outsideStream.Close()))
				{
					var firstByte = await PeekFirstClientByteAsync(cts.Token).ConfigureAwait(false);
					if (firstByte < 0)
					{
						log.Debug("Client {OutsideEndpoint} closed the connection before sending any data", _outsideEP);
						return false;
					}

					if (_listener.RequireClientTds8 && firstByte != 0x16)
					{
						log.Warning("Client {OutsideEndpoint} did not open with a TLS ClientHello; requireClientTds8 is set, dropping connection", _outsideEP);
						await RejectUnreadClientAsync().ConfigureAwait(false);
						return false;
					}

					if (firstByte == 0x16)
					{
						_isStrictClient = true;
						log.Debug("Client {OutsideEndpoint} opened with a TLS ClientHello; using TDS 8.0 strict handshake (ALPN {ApplicationProtocol})", _outsideEP, Tds80ApplicationProtocol);
						return await StartStrictTlsHandshakeAsync(cts.Token).ConfigureAwait(false);
					}

					// TDS 7.x: PRELOGIN arrives in the clear and TLS is negotiated after the PreLogin response.
					_outsideAdapter = new TdsTlsPacketStream(_outsideStream,
					                                         TDSMessageType.TabularResult,
					                                         _packetLength,
					                                         _spid,
					                                         _outsideEP.ToString());
					_outsideSSL = new SslStream(_outsideAdapter);
					return true;
				}
			}
			catch (Exception)
			{
				log.Debug("Error starting handshake for client {OutsideEndpoint}", _outsideEP);
				return false;
			}
		}

		/// <summary>
		/// Reads the first byte of the client stream without consuming it, so that the byte stays available
		/// to whichever handshake path runs next.
		/// </summary>
		private async Task<int> PeekFirstClientByteAsync(CancellationToken cancellationToken)
		{
			var buffer = new byte[1];
			var received = await _outsideClient.Client
			                                    .ReceiveAsync(buffer.AsMemory(0, 1), SocketFlags.Peek, cancellationToken)
			                                    .ConfigureAwait(false);
			return received == 0 ? -1 : buffer[0];
		}

		/// <summary>
		/// Drops a client that was rejected before it sent anything worth keeping, giving it a graceful EOF
		/// rather than a reset. The rejection decision only peeks at the client's first byte, so the rest of
		/// its PRELOGIN is still queued in the receive buffer; closing a socket with unread data makes the
		/// stack answer the peer with RST instead of FIN, which is what Winsock does (the client then sees
		/// WSAECONNRESET, "An existing connection was forcibly closed by the remote host") and what BSD
		/// sockets do too once the peer keeps sending. Shutting down the send side first tells the client no
		/// PRELOGIN response is coming, and draining until its FIN means the socket closes with an empty
		/// receive buffer, so every platform delivers an orderly end of stream.
		/// </summary>
		private async Task RejectUnreadClientAsync()
		{
			try
			{
				_outsideClient.Client.Shutdown(SocketShutdown.Send);

				// Bound the drain: the opening message has already arrived, so the queued bytes are read
				// immediately and a client that still closes promptly hits EOF at once. The budget only
				// caps a client that keeps writing, so it cannot hold the connection open indefinitely.
				using var cts = new CancellationTokenSource(250);
				var discard = new byte[4096];
				while (await _outsideClient.Client.ReceiveAsync(discard, SocketFlags.None, cts.Token).ConfigureAwait(false) > 0)
				{
				}
			}
			catch (Exception)
			{
				// The client may have gone away already, or may still be writing when the budget expires.
				// Closing the socket releases it either way.
			}
		}

		/// <summary>
		/// TDS 7.x client leg: the proxy acts as the TLS server, with handshake records tunnelled in TDS
		/// packets. Runs concurrently with a mandatory server-leg handshake.
		/// </summary>
		private async Task<bool> StartTunnelledClientTlsHandshakeAsync()
		{
			log.Debug("Starting SSL handshake with {OutsideEndpoint}", _outsideEP);
			_state = StateEnum.SslHandshake;
			_outsideAdapter!.Wrapping = true;
			// TDS 7.x clients only tunnel the handshake records. ODBC 18.7 sends its Finished and all later
			// records as raw TLS, so the server must not emit post-handshake records (TLS 1.3 session
			// tickets) while the adapter is still wrapping: the client would parse the TDS packet header as
			// a TLS record and abort with "wrong version number".
			var options = new SslServerAuthenticationOptions
			{
				ServerCertificate = _listener.Certificate,
				AllowTlsResume = false
			};
			try
			{
				await _outsideSSL!.AuthenticateAsServerAsync(options).ConfigureAwait(false);
			}
			catch (Exception e)
			{
				log.Error(e, "Failed to complete SSL handshake with " + _outsideEP);
				return false;
			}
			finally
			{
				_outsideAdapter.Wrapping = false;
			}

			return true;
		}

		/// <summary>
		/// Brings up TLS on the server leg when <c>serverEncryption</c> is <c>strict</c>: TDS 8.0 puts TLS
		/// before PRELOGIN. For <c>optional</c> the leg stays plaintext; <c>mandatory</c> starts its
		/// tunnelled handshake after the PRELOGIN response (see <see cref="StartTunnelledServerTlsHandshakeAsync"/>).
		/// </summary>
		private async Task<bool> StartServerTransportAsync()
		{
			if (_listener.ServerEncryption != ServerEncryptionMode.Strict)
				return true;

			_insideSSL = new SslStream(_insideStream);
			return await AuthenticateWithServerAsync(_insideSSL, true).ConfigureAwait(false);
		}

		/// <summary>
		/// Completes the <c>mandatory</c> server leg's TLS handshake, which starts after the server's
		/// PRELOGIN response has been read.
		/// </summary>
		private async Task<bool> StartTunnelledServerTlsHandshakeAsync()
		{
			log.Debug("Starting SSL handshake with {InsideEndpoint}", _insideEP);
			_insideAdapter = new TdsTlsPacketStream(_insideStream,
			                                        TDSMessageType.PreLogin,
			                                        _packetLength,
			                                        _spid,
			                                        _insideEP.ToString());
			_insideSSL = new SslStream(_insideAdapter);
			_insideAdapter.Wrapping = true;
			try
			{
				return await AuthenticateWithServerAsync(_insideSSL, false).ConfigureAwait(false);
			}
			finally
			{
				_insideAdapter.Wrapping = false;
			}
		}

		/// <summary>
		/// Authenticates the proxy as a TLS client of SQL Server. Certificate validation uses the platform
		/// trust store against <c>serverHostNameInCertificate</c> (or the configured <c>forwardToHost</c>);
		/// <c>serverTrustCertificate</c> disables validation for self-signed servers.
		/// </summary>
		private async Task<bool> AuthenticateWithServerAsync(SslStream sslStream, bool strict)
		{
			var targetHost = string.IsNullOrEmpty(_listener.ServerHostNameInCertificate)
				                 ? _listener.ForwardToHost
				                 : _listener.ServerHostNameInCertificate;
			var options = new SslClientAuthenticationOptions {TargetHost = targetHost};
			if (strict)
				options.ApplicationProtocols = new List<SslApplicationProtocol>
				{
					new SslApplicationProtocol(Tds80ApplicationProtocol)
				};
			if (_listener.ServerTrustCertificate)
				options.RemoteCertificateValidationCallback = (sender, certificate, chain, errors) => true;

			try
			{
				await sslStream.AuthenticateAsClientAsync(options).ConfigureAwait(false);
			}
			catch (Exception)
			{
				log.Error("Failed to complete TDS {TdsVersion} TLS handshake with server {InsideEndpoint}", strict ? "8.0 strict" : "7.x", _insideEP);
				return false;
			}

			if (strict && sslStream.NegotiatedApplicationProtocol == default)
				log.Warning("Server {InsideEndpoint} completed the TDS 8.0 TLS handshake without negotiating the {ApplicationProtocol} ALPN protocol", _insideEP, Tds80ApplicationProtocol);

			log.Debug("Established {TdsVersion} TLS session with server {InsideEndpoint} using {SslProtocol}, cipher suite {NegotiatedCipherSuite}, ALPN '{NegotiatedApplicationProtocol}'", strict ? "TDS 8.0 strict" : "TDS 7.x", _insideEP, sslStream.SslProtocol, sslStream.NegotiatedCipherSuite, sslStream.NegotiatedApplicationProtocol);
			return true;
		}

		/// <summary>
		/// TDS 8.0 strict client leg: TLS is established first, with ALPN "tds/8.0", and PRELOGIN/LOGIN7 are
		/// then read from inside the TLS stream. The server leg is handled separately, according to the
		/// listener's <c>serverEncryption</c> setting.
		/// </summary>
		private async Task<bool> StartStrictTlsHandshakeAsync(CancellationToken cancellationToken)
		{
			_state = StateEnum.SslHandshake;
			_outsideSSL = new SslStream(_outsideStream);
			var options = new SslServerAuthenticationOptions
			{
				ServerCertificate = _listener.Certificate,
				ApplicationProtocols = new List<SslApplicationProtocol>
				{
					new SslApplicationProtocol(Tds80ApplicationProtocol)
				}
			};

			try
			{
				await _outsideSSL.AuthenticateAsServerAsync(options, cancellationToken).ConfigureAwait(false);
			}
			catch (Exception e)
			{
				log.Error(e, "Failed to complete TDS 8.0 strict TLS handshake with " + _outsideEP);
				return false;
			}

			if (_outsideSSL.NegotiatedApplicationProtocol == default)
			{
				if (_listener.RequireClientTds8)
				{
					log.Warning("Client {OutsideEndpoint} completed the TLS handshake without the {ApplicationProtocol} ALPN protocol; requireClientTds8 is set, dropping connection", _outsideEP, Tds80ApplicationProtocol);
					return false;
				}

				log.Warning("Client {OutsideEndpoint} completed the TDS 8.0 TLS handshake without announcing the {ApplicationProtocol} ALPN protocol", _outsideEP, Tds80ApplicationProtocol);
			}

			log.Debug("Established TDS 8.0 strict TLS session with {OutsideEndpoint} using {SslProtocol}, cipher suite {NegotiatedCipherSuite}, ALPN '{NegotiatedApplicationProtocol}'", _outsideEP, _outsideSSL.SslProtocol, _outsideSSL.NegotiatedCipherSuite, _outsideSSL.NegotiatedApplicationProtocol);

			// Back to the normal flow: PRELOGIN comes next, but from inside TLS.
			_state = StateEnum.PreLogin;
			return true;
		}

		private async Task<TDSPreLoginMessage?> ReadPreLoginFromClient()
		{
			// Strict clients already have a TLS session, so every TDS message is read from the SslStream.
			var clientStream = _isStrictClient ? (Stream)ClientTlsStream : (Stream)_outsideStream;

			//Let's give them 10 seconds to send their info.
			var cts = new CancellationTokenSource(10_000);

			try
			{

				//The underlying read on stream doesn't support cancellation so don't bother
				//	with sending the cancellation token. This is ugly as hell, but it will
				//	cause the read to fail.
				using (cts.Token.Register(() => clientStream.Close()))
				{
					// ReSharper disable once MethodSupportsCancellation -- see comment above
					var packetsFromClient = await TDSPacket.ReadAsync(clientStream);
					var packetList = packetsFromClient as List<TDSPacket> ?? packetsFromClient.ToList();
					_spid = packetList[0].SPID;
					var message = TDSMessage.FromPackets(packetList, null, TDSMessageType.PreLogin);
					var preLogin = message as TDSPreLoginMessage;
					if (null == preLogin)
					{
						log.Debug("Client {OutsideEndpoint} sent a {MessageType} message when expecting a PreLogin message", _outsideEP, message!.MessageType);
						return null;
					}

					if (!preLogin.Encryption.HasValue)
					{
						if (!_isStrictClient)
						{
							log.Debug("Client {OutsideEndpoint} sent a PreLogin message without the Encryption setting", _outsideEP);
							return null;
						}

						log.Debug("Client {OutsideEndpoint} sent a strict PreLogin message without the Encryption setting; continuing, the option is ignored in strict mode", _outsideEP);
					}

					if (!_isStrictClient &&
					    preLogin.Encryption == TDSPreLoginMessage.EncryptionEnum.NotSupported)
					{
						log.Debug("Client {OutsideEndpoint} does not support encryption; responding that encryption is required prior to dropping connection", _outsideEP);
						preLogin.Encryption = TDSPreLoginMessage.EncryptionEnum.Required;
						// ReSharper disable once MethodSupportsCancellation -- see comment above using block
						await preLogin.WriteAsPacketsAsync(clientStream, _packetLength, _spid).ConfigureAwait(false);
						return null;
					}

					return preLogin;
				}
			}
			catch (EndOfStreamException)
			{
				log.Debug("Client {OutsideEndpoint} closed the connection before sending any data", _outsideEP);
			}
			catch (IOException)
			{
				log.Debug("IOException reading initial packets from {OutsideEndpoint}, this is typical for scanners, ignore it.", _outsideEP);
			}
			catch (TDSInvalidPacketException)
			{
				log.Debug("Client {OutsideEndpoint} sent invalid TDS data", _outsideEP);
			}
			catch (TDSInvalidMessageException)
			{
				log.Debug("Client {OutsideEndpoint} sent invalid TDS message within valid TDS packets", _outsideEP);
			}
			catch (ObjectDisposedException) when (_state == StateEnum.Closed || cts.IsCancellationRequested)
			{
				if (cts.IsCancellationRequested)
					log.Debug("Client {OutsideEndpoint} never told us anything. Is he mute?", _outsideEP);

				// Normal, ignore it.
			}
			catch (ProtocolViolationException ex)
			{
				log.Debug("Received a protocol violation processing {OutsideEndpoint}. Message {Message}", _outsideEP, ex.Message);
			}
			catch (Exception)
			{
				//Most "errors" are logged as Debug since we don't care about them from a 
				//	long term view. But we should have most caught above, so log what's left
				//	as Error so we can see it easier.
				log.Error("Error reading PreLogin from client {OutsideEndpoint}", _outsideEP);
			}

			return null;
		}

		private async Task ProcessAndForwardPreLogin(TDSPreLoginMessage preLoginMessage)
		{
			if (_isStrictClient)
			{
				// Encryption is implicit in strict mode. A live capture of ODBC Driver 18.7 against SQL Server
				// 2025 CU11 shows the client sending ENCRYPTION=NotSupported (0x02) and the server answering
				// 0x02; answering Strict (0x04) makes the client fail with "Encryption not supported on SQL
				// Server". Mirror the server's response instead of inventing a strict-specific value.
				_encryptionSettingForClient = TDSPreLoginMessage.EncryptionEnum.NotSupported;
			}
			// We always want to talk SSL to the client (outside)
			else if (TDSProxyService.AllowUnencryptedConnections ||
			         preLoginMessage.Encryption == TDSPreLoginMessage.EncryptionEnum.On)
				_encryptionSettingForClient = preLoginMessage.Encryption ?? TDSPreLoginMessage.EncryptionEnum.On;
			else
				_encryptionSettingForClient = TDSPreLoginMessage.EncryptionEnum.Required;

			// The server leg is plaintext TDS 7.x unless serverEncryption asks for classic TLS. TDS 8.0 strict
			// never negotiates encryption through PRELOGIN, so the option is only meaningful in mandatory mode.
			preLoginMessage.Encryption = _listener.ServerEncryption == ServerEncryptionMode.Mandatory
				                             ? TDSPreLoginMessage.EncryptionEnum.On
				                             : TDSPreLoginMessage.EncryptionEnum.NotSupported;
			log.Debug("Forwarding PreLogin request from {OutsideEndpoint} to {InsideEndpoint}", _outsideEP, _insideEP);
			await preLoginMessage.WriteAsPacketsAsync(InsideTdsStream, _packetLength, _spid).ConfigureAwait(false);
		}

		private async Task<TDSPreLoginMessage?> ReadPreLoginResponseFromServer()
		{
			try
			{
				var packetsFromServer = await TDSPacket.ReadAsync(InsideTdsStream).ConfigureAwait(false);
				var packetList = packetsFromServer as List<TDSPacket> ?? packetsFromServer.ToList();
				var firstPacket = packetList[0];
				_spid = firstPacket.SPID;
				var firstPacketType = firstPacket.PacketType;
				if (firstPacketType != TDSMessageType.TabularResult)
				{
					log.Error("Server {InsideEndpoint} responded with a {FirstPacketType} message when expecting a PreLogin response", _insideEP, firstPacketType);
					return null;
				}

				var preLoginResponse =
					(TDSPreLoginMessage?)TDSMessage.FromPackets(packetList, TDSMessageType.PreLogin);
				if (!preLoginResponse!.Version.HasValue)
				{
					log.Error("Server {InsideEndpoint}'s PreLogin response lacked required VersionInfo element; dropping connection to {OutsideEndpoint}", _insideEP, _outsideEP);
					return null;
				}

				_serverSoftwareVersion = preLoginResponse.Version.GetValueOrDefault().Version;
				switch (_listener.ServerEncryption)
				{
					case ServerEncryptionMode.Strict:
						// TDS 8.0 ignores the PRELOGIN ENCRYPTION option: the TLS session already protects the leg.
						log.Debug("Server {InsideEndpoint} answered PRELOGIN ENCRYPTION = {Encryption} over strict TLS; ignoring it", _insideEP, preLoginResponse.Encryption);
						break;
					case ServerEncryptionMode.Mandatory:
						if (preLoginResponse.Encryption != TDSPreLoginMessage.EncryptionEnum.On &&
						    preLoginResponse.Encryption != TDSPreLoginMessage.EncryptionEnum.Required)
						{
							log.Error("Server {InsideEndpoint} refused encryption (PRELOGIN ENCRYPTION = {Encryption}) but serverEncryption is mandatory; dropping connection to {OutsideEndpoint}", _insideEP, preLoginResponse.Encryption, _outsideEP);
							return null;
						}

						// On (0x01) means the server honoured our request; Required (0x03) means Force
						// Encryption = Yes forced it to demand TLS even if the PRELOGIN request had asked
						// for none. Both are satisfied by the tunnelled handshake below.
						log.Debug("Server {InsideEndpoint} accepted mandatory encryption with PRELOGIN ENCRYPTION = {Encryption}", _insideEP, preLoginResponse.Encryption);
						break;
					default:
						if (preLoginResponse.Encryption == TDSPreLoginMessage.EncryptionEnum.Required)
						{
							log.Error("Server {InsideEndpoint} requires encryption; dropping connection to {OutsideEndpoint}", _insideEP, _outsideEP);
							return null;
						}

						break;
				}

				return preLoginResponse;
			}
			catch (EndOfStreamException)
			{
				log.Information("Server {InsideEndpoint} closed the connection before sending any data back for {OutsideEndpoint}", _insideEP, _outsideEP);
			}
			catch (TDSInvalidPacketException)
			{
				log.Error("Server {InsideEndpoint} sent invalid TDS data for {OutsideEndpoint}", _insideEP, _outsideEP);
			}
			catch (TDSInvalidMessageException)
			{
				log.Error("Server {InsideEndpoint} sent invalid TDS message within valid TDS packets for {OutsideEndpoint}", _insideEP, _outsideEP);
			}
			catch (Exception)
			{
				log.Error("Error reading PreLogin response from server {InsideEndpoint} for client {OutsideEndpoint}", _insideEP, _outsideEP);
			}

			return null;
		}

		private async Task ProcessAndForwardPreLoginResponse(TDSPreLoginMessage preLoginResponse)
		{
			// Set encryption flag to the appropriate value to turn encryption on given the flag in the initial PreLogin request
			preLoginResponse.Encryption = _encryptionSettingForClient;
			log.Debug("Forwarding PreLogin response from {InsideEndpoint} to {OutsideEndpoint} with Encryption = {Encryption}", _insideEP, _outsideEP, preLoginResponse.Encryption);

			// For strict clients the response has to travel inside the already established TLS session; for
			// TDS 7.x clients it goes out in the clear, because their TLS handshake has not happened yet.
			var clientStream = _isStrictClient ? (Stream)ClientTlsStream : (Stream)_outsideStream;
			await preLoginResponse.WriteAsPacketsAsync(clientStream,
			                                           _packetLength,
			                                           _spid,
			                                           overrideMessageType: TDSMessageType.TabularResult);
		}

		private async Task<TDSLogin7Message?> ReadLogin7FromClient()
		{
			try
			{
				var cts = new CancellationTokenSource(30_000);
				var packetsFromClient = await TDSPacket.ReadAsync(ClientTlsStream, cts.Token);
				var packetList = packetsFromClient as List<TDSPacket> ?? packetsFromClient.ToList();
				_spid = packetList[0].SPID;
				var message = TDSMessage.FromPackets(packetList);
				if (!(message is TDSLogin7Message login7))
				{
					log.Error("Client {OutsideEndpoint} sent a {MessageType} message when expecting a Login7 message", _outsideEP, message!.MessageType);
					return null;
				}

				_packetLength = (ushort)Math.Min(ushort.MaxValue, Math.Max(MinimumPacketLimit, login7.PacketSize));
				_clientTdsVersion = login7.TdsVersion;
				if (!string.IsNullOrEmpty(login7.AttachDBFile) ||
				    (TdsVersions.IsAtLeast72(_clientTdsVersion) &&
				     (login7.OptionFlags3 &
				      TDSLogin7Message.OptionFlags3Enum
				                      .UserInstance) !=
				     0))
				{
					log.Information("Client {OutsideEndpoint} requested a user instance; denying login & dropping connection", _outsideEP);
					await SendLogin7DeniedResponse("User instances not permitted.").ConfigureAwait(false);
					return null;
				}

				if ((login7.OptionFlags2 & TDSLogin7Message.OptionFlags2Enum.IntegratedSecurity) != 0)
				{
					log.Information("Client {OutsideEndpoint} requested integrated security; denying login & dropping connection", _outsideEP);
					await SendLogin7DeniedResponse("Integrated Security not supported.").ConfigureAwait(false);
					return null;
				}

				if (null != login7.SSPI && 0 != login7.SSPI.Length)
				{
					log.Information("Client {OutsideEndpoint} requested SSPI; denying login & dropping connection", _outsideEP);
					await SendLogin7DeniedResponse("SSPI is not supported.").ConfigureAwait(false);
					return null;
				}

				if (null != login7.FeatureExt &&
				    login7.FeatureExt.Any(fe => fe.FeatureId == TDSLogin7Message.FeatureId.FedAuth))
				{
					log.Information("Client {OutsideEndpoint} requested federated authentication; denying login & dropping connection", _outsideEP);
					await SendLogin7DeniedResponse("Federated authentication is not supported.").ConfigureAwait(false);
					return null;
				}

				return login7;
			}
			catch (EndOfStreamException)
			{
				log.Information("Client {OutsideEndpoint} closed the connection before sending a Login7 message", _outsideEP);
			}
			catch (TDSInvalidPacketException)
			{
				log.Error("Client {OutsideEndpoint} sent invalid TDS data", _outsideEP);
			}
			catch (TDSInvalidMessageException)
			{
				log.Error("Client {OutsideEndpoint} sent invalid TDS message within valid TDS packets", _outsideEP);
			}
			catch (TaskCanceledException)
			{
				log.Error("Timed out reading Login7 from client {OutsideEndpoint}", _outsideEP);
			}
			catch (Exception)
			{
				log.Error("Error reading Login7 from client {OutsideEndpoint}", _outsideEP);
			}

			return null;
		}

		private async Task SendLogin7DeniedResponse(string errorMessage)
		{
			uint presumedServerTdsVersion;
			if (_serverSoftwareVersion >= 0x0B000000) // 2012 (11.0.yyyy)
				presumedServerTdsVersion = 0x74000004;
			else if (_serverSoftwareVersion >= 0x0A320000) // 2008 R2 (10.50.yyyy)
				presumedServerTdsVersion = 0x730B0003;
			else if (_serverSoftwareVersion >= 0x0A000000) // 2008 (10.x.yyyy)
				presumedServerTdsVersion = 0x730A0003;
			else if (_serverSoftwareVersion >= 0x09000000) // 2005 (9.x.yyyy)
				presumedServerTdsVersion = 0x72090002;
			else if (_serverSoftwareVersion >= 0x08000180) // 2000 SP1 (8.0.384)
				presumedServerTdsVersion = 0x71000001;
			else if (_serverSoftwareVersion >= 0x08000000) // 2000 (8.0.yyy)
				presumedServerTdsVersion = 0x07010000;
			else // 7.0
				presumedServerTdsVersion = 0x07000000;

			// NOTE: Cannot use await from here down to after the call to msg.BuildMessage() because TDSToken is stored in a ThreadStatic and await may cause thread hopping
			TDSToken.TdsVersion = presumedServerTdsVersion;
			var msg = new TDSTabularDataMessage();
			msg.AddTokens(new TDSErrorToken(msg)
			              {
				              Number = 50000,
				              State = 1,
				              Class = 14,
				              MsgText = "Login failed. " + errorMessage
			              },
			              new TDSDoneToken(msg)
			              {
				              Status = TDSDoneToken.StatusEnum.Final | TDSDoneToken.StatusEnum.Error
			              });
			msg.BuildMessage();

			await msg.WriteAsPacketsAsync(_encryptionSettingForClient == TDSPreLoginMessage.EncryptionEnum.Off
				                              ? (Stream)_outsideStream
				                              : ClientTlsStream,
			                              _packetLength,
			                              _spid)
			         .ConfigureAwait(false);
		}

		private async Task ProcessAndForwardLogin7(TDSLogin7Message login7, AuthenticationResult authResult)
		{
			// TDS 8.0's 0x08000000 is structurally 7.4 but numerically below every 7.x value, so a raw
			// "greater than" clamp would leave it untouched and hand it to a plaintext 7.x server leg.
			// A strict server leg speaks TDS 8.0 itself, so the client's version is passed through there.
			if (_listener.ServerEncryption != ServerEncryptionMode.Strict)
				login7.TdsVersion = TdsVersions.ClampTo74(login7.TdsVersion);
			string displayUserAt = (authResult.DisplayUsername ?? login7.UserName) + "@";
			string ipAddress = _outsideEP.Address.ToString();
			string host = login7.HostName ?? "";
			if (displayUserAt.Length + host.Length + ipAddress.Length + ("" == host ? 0 : 3) <= 128)
				// Can fit "username@hostname (ip address)" or if no hostname, "username@ip address"
				login7.HostName = displayUserAt + ("" == host ? ipAddress : host + " (" + ipAddress + ")");
			else if (displayUserAt.Length + ipAddress.Length > 128)
				// ReSharper disable once CommentTypo
				// Can't even fit "username@ip address", show "usern...@ip address"
				login7.HostName = displayUserAt.Substring(124 - ipAddress.Length) + "...@" + ipAddress;
			else if (displayUserAt.Length + ipAddress.Length + Math.Min(3, host.Length) > 124)
				// Can't fit the shorter of either "username@hostname (ip address)" or "username@... (ip address)", show "username@ip address"
				login7.HostName = displayUserAt + ipAddress;
			else
				// Show username@hos... (ip address)"
				login7.HostName = displayUserAt +
				                  host.Substring(122 - (displayUserAt.Length + host.Length + ipAddress.Length));
			login7.UserName = authResult.ConnectAsUser;
			login7.Password = authResult.ConnectUsingPassword;
			login7.Database = authResult.ConnectToDatabase;
			await login7.WriteAsPacketsAsync(InsideTdsStream, _packetLength, _spid).ConfigureAwait(false);
		}

		private async Task<bool> ReadAndProcessLogin7Response()
		{
			// do/while(false) is a hack to allow break statements to jump out of a block
			// Lets us avoid nesting ifs
			do
			{
				TDSTabularDataMessage? loginResponse = null;

				try
				{
					var packetsFromServer = await TDSPacket.ReadAsync(InsideTdsStream).ConfigureAwait(false);
					var packetList = packetsFromServer as List<TDSPacket> ?? packetsFromServer.ToList();

					var firstPacket = packetList[0];
					var firstPacketType = firstPacket.PacketType;
					if (firstPacketType != TDSMessageType.TabularResult)
					{
						log.Error("Server {InsideEndpoint} responded with a {FirstPacketType} message when expecting a Login response", _insideEP, firstPacketType);
						break;
					}

					if (TDSMessage.FromPackets(packetList) is not TDSTabularDataMessage response)
					{
						log.Error("Server {InsideEndpoint} sent a non-tabular login response for {OutsideEndpoint}", _insideEP, _outsideEP);
						break;
					}

					loginResponse = response;
					var tokenList = response.Tokens as List<TDSToken> ?? response.Tokens.ToList();
					if (tokenList.All(t => t.TokenId != TDSTokenType.LoginAck))
					{
						// Server denied login. Log the error/info message(s) but forward only a generic login denied message to the client.
						var messageTokens = tokenList.OfType<TDSMessageToken>().ToList();
						log.Error("SQL Server denied login with the following error messages:\r\n\t{ErrorMessages}", messageTokens.Count == 0 ? "(none)" : string.Join("\r\n\t", messageTokens));
						break;
					}

					// Login was accepted, forward response to client
					await loginResponse
					      .WriteAsPacketsAsync(_encryptionSettingForClient == TDSPreLoginMessage.EncryptionEnum.Off
						                           ? (Stream)_outsideStream
						                           : ClientTlsStream,
					                           _packetLength,
					                           _spid)
					      .ConfigureAwait(false);
					return true;
				}
				catch (EndOfStreamException)
				{
					log.Information("Server {InsideEndpoint} closed the connection before responding to LOGIN7 for {OutsideEndpoint}", _insideEP, _outsideEP);
				}
				catch (TDSInvalidPacketException)
				{
					log.Error("Server {InsideEndpoint} sent invalid TDS data for {OutsideEndpoint}", _insideEP, _outsideEP);
				}
				catch (TDSInvalidMessageException)
				{
					var payload = loginResponse?.DumpReceivedPayload("    ");
					payload = string.IsNullOrEmpty(payload) ? "<no payload>" : "\r\nMessage received:\r\n" + payload;
					log.Error("Server {InsideEndpoint} sent invalid TDS message within valid TDS packets for {OutsideEndpoint}{Payload}", _insideEP, _outsideEP, payload);
				}
				catch (Exception)
				{
					log.Error("Error reading Login response from server {InsideEndpoint} for client {OutsideEndpoint}", _insideEP, _outsideEP);
				}
			} while (false);

			await SendLogin7DeniedResponse("Login denied");
			return false;
		}

		private async Task Connected()
		{
			_state = StateEnum.Connected;

			// One line per successfully authenticated client: metadata only, never credentials or queries.
			log.Information("Connection from {RemoteEndPoint} to {TargetName} opened at {OpenedUtc:O} and logged in after {LoginMs:F0} ms (client TDS {ClientTdsVersion:X8}, server leg {ServerEncryption})",
				_outsideEP, _listener.Name, _openedUtc, _lifetime.Elapsed.TotalMilliseconds, _clientTdsVersion, _listener.ServerEncryption);

			await Task.WhenAll(ForwardOutsideToInside(), ForwardInsideToOutside());
		}

		/// <summary>
		/// Sends a TLS close_notify to SQL Server when the server leg is encrypted. Strict servers, like strict
		/// clients, treat a bare TCP FIN without one as a truncated TLS stream.
		/// </summary>
		private async Task ShutdownInsideTlsAsync()
		{
			if (null == _insideSSL)
				return;

			try
			{
				await _insideSSL.ShutdownAsync().ConfigureAwait(false);
			}
			catch (Exception)
			{
				log.Debug("Error sending TLS close_notify to {InsideEndpoint}", _insideEP);
			}
		}

		private async Task ForwardOutsideToInside()
		{
			try
			{
				Stream outsideStream = (_encryptionSettingForClient == TDSPreLoginMessage.EncryptionEnum.Off
					                     ? (Stream)_outsideStream
					                     : ClientTlsStream);
				var outsideStreamName = _encryptionSettingForClient == TDSPreLoginMessage.EncryptionEnum.Off
					                        ? "_outsideStream"
					                        : "_outsideSSL";
				var packetTypeBuffer = new byte[1];
				while (true)
				{
					var bytesRead = await outsideStream.ReadAsync(packetTypeBuffer, 0, 1).ConfigureAwait(false);
					if (bytesRead > 0)
					{
						if (TDSPacket.IsTDSPacketType(packetTypeBuffer[0]))
						{
							var tdsType = (TDSMessageType)packetTypeBuffer[0];
							var packet = await TDSPacket.ReadSinglePacketAsync(tdsType, outsideStream, false);
							if (VerboseLogging)
								log.Debug("Read TDS {TdsType} packet of {Length} bytes from {OutsideEndpoint} on {OutsideStreamName}, forwarding to {InsideEndpoint}", tdsType, packet.Length, _outsideEP, outsideStreamName, _insideEP);
							await packet.WriteToStreamAsync(InsideTdsStream);
						}
						else if (SMPPacket.IsSMPPacketType(packetTypeBuffer[0]))
						{
							var smpType = (SmpPacketType)packetTypeBuffer[0];
							var packet = await SMPPacket.ReadFromStreamAsync(outsideStream, false, smpType);
							if (null == packet)
							{
								// The packet type byte arrived but the stream ended before the header did.
								log.Debug("SMP stream closed mid-header for {OutsideEndpoint}; ending forward loop", _outsideEP);
								break;
							}
							if (VerboseLogging)
								log.Debug("Read SMP (MARS) {Flags} packet of {Length} bytes from {OutsideEndpoint} on {OutsideStreamName}, forwarding to {InsideEndpoint}", packet.Flags, packet.Length, _outsideEP, outsideStreamName, _insideEP);
							await packet.WriteToStreamAsync(InsideTdsStream);
						}
						else
						{
							log.Error("Unexpected message type {PacketTypeBuffer:X2} received from {OutsideEndpoint} on {OutsideStreamName} - killing connection.", packetTypeBuffer[0], _outsideEP, outsideStreamName);
							Close();
							return;
						}
					}
					else
						break;
				}

				log.Debug("Closing _insideClient for Send to {InsideEndpoint} and _outsideClient for Receive from {OutsideEndpoint}", _insideEP, _outsideEP);
				await ShutdownInsideTlsAsync().ConfigureAwait(false);
				_insideClient.Client.Shutdown(SocketShutdown.Send);
				_outsideClient.Client.Shutdown(SocketShutdown.Receive);
			}
			catch (ObjectDisposedException)
			{
				// Swallow ObjectDisposedExceptions if (and only if) we've shut down already
				if (_state != StateEnum.Closed)
					throw;
			}
		}

		private async Task ForwardInsideToOutside()
		{
			try
			{
				Stream outsideStream = (_encryptionSettingForClient == TDSPreLoginMessage.EncryptionEnum.Off
					                     ? (Stream)_outsideStream
					                     : ClientTlsStream);
				bool flushAfterWrite = _encryptionSettingForClient != TDSPreLoginMessage.EncryptionEnum.Off;
				var packetTypeBuffer = new byte[1];
				Task? flushTask = null;
				while (true)
				{
					var bytesRead = await InsideTdsStream.ReadAsync(packetTypeBuffer, 0, 1).ConfigureAwait(false);
					if (bytesRead > 0)
					{
						if (TDSPacket.IsTDSPacketType(packetTypeBuffer[0]))
						{
							var tdsType = (TDSMessageType)packetTypeBuffer[0];
							var packet = await TDSPacket.ReadSinglePacketAsync(tdsType, InsideTdsStream, false);
							if (VerboseLogging)
								log.Debug("Read TDS {TdsType} packet of {Length} bytes from {InsideEndpoint} for {OutsideEndpoint}", tdsType, packet.Length, _insideEP, _outsideEP);
							if (null != flushTask)
							{
								await flushTask!.ConfigureAwait(false);
								flushTask = null;
							}

							await packet.WriteToStreamAsync(outsideStream);
						}
						else if (SMPPacket.IsSMPPacketType(packetTypeBuffer[0]))
						{
							var smpType = (SmpPacketType)packetTypeBuffer[0];
							var packet = await SMPPacket.ReadFromStreamAsync(InsideTdsStream, false, smpType);
							if (null == packet)
							{
								// The packet type byte arrived but the stream ended before the header did.
								log.Debug("SMP stream closed mid-header for {InsideEndpoint}; ending forward loop", _insideEP);
								break;
							}
							if (VerboseLogging)
								log.Debug("Read SMP (MARS) {Flags} packet of {Length} bytes from {InsideEndpoint} for {OutsideEndpoint}", packet.Flags, packet.Length, _insideEP, _outsideEP);
							if (null != flushTask)
							{
								await flushTask.ConfigureAwait(false);
								flushTask = null;
							}

							await packet.WriteToStreamAsync(outsideStream);
						}
						else
						{
							log.Error("Unexpected message type {PacketTypeBuffer:X2} received from {InsideEndpoint} for {OutsideEndpoint} - killing connection.", packetTypeBuffer[0], _insideEP, _outsideEP);
							Close();
							return;
						}
					}
					else
						break;

					// Flush the write if we're writing to SSL, since it seems the ODBC and OLEDB drivers need the ends of TDS messages to be the ends of SSL packets.
					if (flushAfterWrite)
						// NOTE: don't await flush here, await it immediately before writing; that way we can read before the flush is complete
						flushTask = outsideStream.FlushAsync();
				}

				log.Debug("{Action} _outsideClient for Send to {InsideEndpoint} and _insideClient for Receive for {OutsideEndpoint}", flushAfterWrite ? "Flushing _outsideSSL and closing" : "Closing", _insideEP, _outsideEP);
				if (flushAfterWrite)
					_outsideSSL!.Flush();

				if (_isStrictClient)
				{
					// Strict clients treat a bare TCP FIN without a TLS close_notify as truncation. The 7.x
					// path cannot do this because its SslStream is layered over the packet adapter.
					try
					{
						await _outsideSSL!.ShutdownAsync().ConfigureAwait(false);
					}
					catch (Exception)
					{
						log.Debug("Error sending TLS close_notify to {OutsideEndpoint}", _outsideEP);
					}
				}

				_outsideClient.Client.Shutdown(SocketShutdown.Send);
				_insideClient.Client.Shutdown(SocketShutdown.Receive);
			}
			catch (ObjectDisposedException)
			{
				// Swallow ObjectDisposedExceptions if (and only if) we've shut down already
				if (_state != StateEnum.Closed)
					throw;
			}
		}
	}
}
