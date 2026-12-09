using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using TDSProtocol;
using TDSProxy.Authentication;
using TDSProxy.Configuration;

namespace TDSProxy
{
	class TDSConnection : IDisposable
	{
		#region Log4Net

		private static readonly log4net.ILog log =
			log4net.LogManager.GetLogger(System.Reflection.MethodBase.GetCurrentMethod().DeclaringType);

		#endregion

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
		TdsTlsPacketStream _outsideAdapter;
		SslStream _outsideSSL;
		readonly IPEndPoint _outsideEP;
		readonly TcpClient _insideClient;
		readonly NetworkStream _insideStream;

		// Server-leg TLS. Strict mode creates this before PRELOGIN; mandatory mode creates it after the
		// PRELOGIN response, on top of a second packet-wrapping adapter.
		TdsTlsPacketStream _insideAdapter;
		SslStream _insideSSL;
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

		/// <summary>The stream carrying TDS to and from SQL Server; TLS when the server leg is encrypted.</summary>
		private Stream InsideTdsStream => (Stream)_insideSSL ?? _insideStream;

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

			_outsideEP = (IPEndPoint)outsideClient.Client.RemoteEndPoint;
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

		private void service_Stopping(object sender, EventArgs e)
		{
			if (VerboseLogging)
				log.Debug("Closing connection to {0} due to service shutdown");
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
				//Log this at Info level so we can see disconnects
				log.InfoFormat("Closing connection from {0} that was forwarding to {1}", _outsideEP, _insideEP);
				Interlocked.Decrement(ref ActiveConnectionCount);
				_state = StateEnum.Closed;
				_service.Stopping -=
					service_Stopping; // NOTE: VERY IMPORTANT, DO NOT REMOVE - this prevents memory leaks
				try
				{
					_insideSSL?.Close();
				}
				catch (Exception e)
				{
					log.Error($"Error closing inbound SSL stream for connection from {_outsideEP}", e);
				}

				try
				{
					_insideAdapter?.Close();
				}
				catch (Exception e)
				{
					log.Error($"Error closing inbound SSL adapter for connection from {_outsideEP}", e);
				}

				try
				{
					_insideStream.Close();
				}
				catch (Exception e)
				{
					log.Error($"Error closing inside stream for connection from {_outsideEP}", e);
				}

				try
				{
					_outsideSSL?.Close();
				}
				catch (Exception e)
				{
					log.Error($"Error closing outbound SSL stream for connection from {_outsideEP}", e);
				}

				try
				{
					_outsideAdapter?.Close();
				}
				catch (Exception e)
				{
					log.Error($"Error closing SSL adapter for connection from {_outsideEP}", e);
				}

				try
				{
					// Close the outside socket too: a connection rejected before any TLS object exists
					// (for example by requireClientTds8) would otherwise leave the client waiting forever.
					_outsideClient.Close();
				}
				catch (Exception e)
				{
					log.Error($"Error closing outside client for connection from {_outsideEP}", e);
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
				log.DebugFormat("Received PreLogin message from {0}, will forward to {1}", _outsideEP, _insideEP);

				// A strict server leg has to be encrypted before the first TDS message goes out; the
				// mandatory leg starts its TLS handshake after the PRELOGIN response, further below.
				if (!await StartServerTransportAsync().ConfigureAwait(false))
					return;

				await ProcessAndForwardPreLogin(preLoginFromClient).ConfigureAwait(false);

				var preLoginResponse = await ReadPreLoginResponseFromServer().ConfigureAwait(false);
				if (null == preLoginResponse)
				{
					log.WarnFormat("Bad response from prelogin for {0} from {1}.\r\n{2}\r\n{3}",
					               _outsideEP,
					               _insideEP,
					               preLoginFromClient.DumpReceivedPayload(),
					               preLoginFromClient.DumpPayload());
					return;
				}

				log.DebugFormat("Received PreLogin response for {0} from {1}", _outsideEP, _insideEP);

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
					log.DebugFormat("TLS handshake failed for {0}; dropping connection", _outsideEP);
					return;
				}

				if (!TDSProxyService.SkipLoginProcessing)
				{
					_state = StateEnum.Login;

					// NOTE: HashAlgorithm/HashStrength/CipherAlgorithm/CipherStrength on SslStream are
					// obsolete on modern .NET; the negotiated cipher suite describes the whole combination.
					log.DebugFormat(
						"Established {0} session using cipher suite {1} with {2}",
						_outsideSSL.SslProtocol,
						_outsideSSL.NegotiatedCipherSuite,
						_outsideEP);

					var login7 = await ReadLogin7FromClient().ConfigureAwait(false);
					if (null == login7)
						return;
					log.DebugFormat("Received Login7 message from {0} with user '{1}' and database '{2}'",
					                _outsideEP,
					                login7.UserName,
					                login7.Database);

					if (string.Equals(login7.UserName, "sa", StringComparison.OrdinalIgnoreCase))
					{
						log.InfoFormat("Quick exit on 'sa' attempt. Login denied for remote client {0}.", _outsideEP);
						return;
					}

					AuthenticationResult authResult = null;
					foreach (var lazyA in _listener.Authenticators)
					{
						authResult = lazyA.Value.Authenticate(_outsideEP.Address,
						                                          login7.UserName,
						                                          login7.Password,
						                                          login7.Database);
						if (authResult?.AllowConnection == true) break;
					}

					bool authOk = null != authResult && authResult.AllowConnection;
					if (!authOk)
					{
						log.InfoFormat("Authentication failed for user '{0}', database '{1}' for remote client {2}",
						               login7.UserName,
						               login7.Database,
						               _outsideEP);
						await SendLogin7DeniedResponse("Username or password incorrect.").ConfigureAwait(false);
						return;
					}

					log.InfoFormat(
						"Authentication successful for user '{0}', database '{1}' for remote client {2}; connecting to {3}, db '{4}' as user '{5}'",
						login7.UserName,
						login7.Database,
						_outsideEP,
						_insideEP,
						authResult.ConnectToDatabase,
						authResult.ConnectAsUser);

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

					log.DebugFormat("Received SSL-encrypted Login7 message from {0}, forwarding unencrypted to {1}",
					                _outsideEP,
					                _insideEP);

					await login7.WriteAsPacketsAsync(InsideTdsStream, _packetLength, _spid);
				}

				log.DebugFormat("Connection with {0} forwarding to {1} without further interpretation",
				                _outsideEP,
				                _insideEP);

				await Connected().ConfigureAwait(false);
			}
			catch (Exception e)
			{
				log.Error($"Error processing connection for client {_outsideEP}, server {_insideEP}", e);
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
						log.DebugFormat("Client {0} closed the connection before sending any data", _outsideEP);
						return false;
					}

					if (_listener.RequireClientTds8 && firstByte != 0x16)
					{
						log.WarnFormat(
							"Client {0} did not open with a TLS ClientHello; requireClientTds8 is set, dropping connection",
							_outsideEP);
						return false;
					}

					if (firstByte == 0x16)
					{
						_isStrictClient = true;
						log.DebugFormat(
							"Client {0} opened with a TLS ClientHello; using TDS 8.0 strict handshake (ALPN {1})",
							_outsideEP,
							Tds80ApplicationProtocol);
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
			catch (Exception e)
			{
				log.Debug($"Error starting handshake for client {_outsideEP}", e);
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
		/// TDS 7.x client leg: the proxy acts as the TLS server, with handshake records tunnelled in TDS
		/// packets. Runs concurrently with a mandatory server-leg handshake.
		/// </summary>
		private async Task<bool> StartTunnelledClientTlsHandshakeAsync()
		{
			log.DebugFormat("Starting SSL handshake with {0}", _outsideEP);
			_state = StateEnum.SslHandshake;
			_outsideAdapter.Wrapping = true;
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
				await _outsideSSL.AuthenticateAsServerAsync(options).ConfigureAwait(false);
			}
			catch (Exception e)
			{
				log.Error("Failed to complete SSL handshake with " + _outsideEP, e);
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
			log.DebugFormat("Starting SSL handshake with {0}", _insideEP);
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
			catch (Exception e)
			{
				log.Error($"Failed to complete TDS {(strict ? "8.0 strict" : "7.x")} TLS handshake with server {_insideEP}",
				          e);
				return false;
			}

			if (strict && sslStream.NegotiatedApplicationProtocol == default)
				log.WarnFormat("Server {0} completed the TDS 8.0 TLS handshake without negotiating the {1} ALPN protocol",
				               _insideEP,
				               Tds80ApplicationProtocol);

			log.DebugFormat(
				"Established {0} TLS session with server {1} using {2}, cipher suite {3}, ALPN '{4}'",
				strict ? "TDS 8.0 strict" : "TDS 7.x",
				_insideEP,
				sslStream.SslProtocol,
				sslStream.NegotiatedCipherSuite,
				sslStream.NegotiatedApplicationProtocol);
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
				log.Error("Failed to complete TDS 8.0 strict TLS handshake with " + _outsideEP, e);
				return false;
			}

			if (_outsideSSL.NegotiatedApplicationProtocol == default)
			{
				if (_listener.RequireClientTds8)
				{
					log.WarnFormat(
						"Client {0} completed the TLS handshake without the {1} ALPN protocol; requireClientTds8 is set, dropping connection",
						_outsideEP,
						Tds80ApplicationProtocol);
					return false;
				}

				log.WarnFormat("Client {0} completed the TDS 8.0 TLS handshake without announcing the {1} ALPN protocol",
				               _outsideEP,
				               Tds80ApplicationProtocol);
			}

			log.DebugFormat(
				"Established TDS 8.0 strict TLS session with {0} using {1}, cipher suite {2}, ALPN '{3}'",
				_outsideEP,
				_outsideSSL.SslProtocol,
				_outsideSSL.NegotiatedCipherSuite,
				_outsideSSL.NegotiatedApplicationProtocol);

			// Back to the normal flow: PRELOGIN comes next, but from inside TLS.
			_state = StateEnum.PreLogin;
			return true;
		}

		private async Task<TDSPreLoginMessage> ReadPreLoginFromClient()
		{
			// Strict clients already have a TLS session, so every TDS message is read from the SslStream.
			var clientStream = _isStrictClient ? (Stream)_outsideSSL : _outsideStream;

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
						log.DebugFormat("Client {0} sent a {1} message when expecting a PreLogin message",
							_outsideEP,
							message.MessageType);
						return null;
					}

					if (!preLogin.Encryption.HasValue)
					{
						if (!_isStrictClient)
						{
							log.DebugFormat("Client {0} sent a PreLogin message without the Encryption setting",
								_outsideEP);
							return null;
						}

						log.DebugFormat(
							"Client {0} sent a strict PreLogin message without the Encryption setting; continuing, the option is ignored in strict mode",
							_outsideEP);
					}

					if (!_isStrictClient &&
					    preLogin.Encryption == TDSPreLoginMessage.EncryptionEnum.NotSupported)
					{
						log.DebugFormat(
							"Client {0} does not support encryption; responding that encryption is required prior to dropping connection",
							_outsideEP);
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
				log.DebugFormat("Client {0} closed the connection before sending any data", _outsideEP);
			}
			catch (IOException)
			{
				log.DebugFormat(
					"IOException reading initial packets from {0}, this is typical for scanners, ignore it.",
					_outsideEP);
			}
			catch (TDSInvalidPacketException ipe)
			{
				log.Debug($"Client {_outsideEP} sent invalid TDS data", ipe);
			}
			catch (TDSInvalidMessageException ime)
			{
				log.Debug($"Client {_outsideEP} sent invalid TDS message within valid TDS packets", ime);
			}
			catch (ObjectDisposedException) when (_state == StateEnum.Closed || cts.IsCancellationRequested)
			{
				if (cts.IsCancellationRequested)
					log.DebugFormat("Client {0} never told us anything. Is he mute?", _outsideEP);

				// Normal, ignore it.
			}
			catch (ProtocolViolationException ex)
			{
				log.DebugFormat("Received a protocol violation processing {0}. Message {1}", _outsideEP, ex.Message);
			}
			catch (Exception e)
			{
				//Most "errors" are logged as Debug since we don't care about them from a 
				//	long term view. But we should have most caught above, so log what's left
				//	as Error so we can see it easier.
				log.Error($"Error reading PreLogin from client {_outsideEP}", e);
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
			log.DebugFormat("Forwarding PreLogin request from {0} to {1}", _outsideEP, _insideEP);
			await preLoginMessage.WriteAsPacketsAsync(InsideTdsStream, _packetLength, _spid).ConfigureAwait(false);
		}

		private async Task<TDSPreLoginMessage> ReadPreLoginResponseFromServer()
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
					log.ErrorFormat("Server {0} responded with a {1} message when expecting a PreLogin response",
					                _insideEP,
					                firstPacketType);
					return null;
				}

				var preLoginResponse =
					(TDSPreLoginMessage)TDSMessage.FromPackets(packetList, TDSMessageType.PreLogin);
				if (!preLoginResponse.Version.HasValue)
				{
					log.ErrorFormat(
						"Server {0}'s PreLogin response lacked required VersionInfo element; dropping connection to {1}",
						_insideEP,
						_outsideEP);
					return null;
				}

				_serverSoftwareVersion = preLoginResponse.Version.GetValueOrDefault().Version;
				switch (_listener.ServerEncryption)
				{
					case ServerEncryptionMode.Strict:
						// TDS 8.0 ignores the PRELOGIN ENCRYPTION option: the TLS session already protects the leg.
						log.DebugFormat("Server {0} answered PRELOGIN ENCRYPTION = {1} over strict TLS; ignoring it",
						                _insideEP,
						                preLoginResponse.Encryption);
						break;
					case ServerEncryptionMode.Mandatory:
						if (preLoginResponse.Encryption != TDSPreLoginMessage.EncryptionEnum.On &&
						    preLoginResponse.Encryption != TDSPreLoginMessage.EncryptionEnum.Required)
						{
							log.ErrorFormat(
								"Server {0} refused encryption (PRELOGIN ENCRYPTION = {1}) but serverEncryption is mandatory; dropping connection to {2}",
								_insideEP,
								preLoginResponse.Encryption,
								_outsideEP);
							return null;
						}

						// On (0x01) means the server honoured our request; Required (0x03) means Force
						// Encryption = Yes forced it to demand TLS even if the PRELOGIN request had asked
						// for none. Both are satisfied by the tunnelled handshake below.
						log.DebugFormat("Server {0} accepted mandatory encryption with PRELOGIN ENCRYPTION = {1}",
						                _insideEP,
						                preLoginResponse.Encryption);
						break;
					default:
						if (preLoginResponse.Encryption == TDSPreLoginMessage.EncryptionEnum.Required)
						{
							log.ErrorFormat("Server {0} requires encryption; dropping connection to {1}",
							                _insideEP,
							                _outsideEP);
							return null;
						}

						break;
				}

				return preLoginResponse;
			}
			catch (EndOfStreamException)
			{
				log.InfoFormat("Server {0} closed the connection before sending any data back for {1}",
				               _insideEP,
				               _outsideEP);
			}
			catch (TDSInvalidPacketException ipe)
			{
				log.Error($"Server {_insideEP} sent invalid TDS data for {_outsideEP}", ipe);
			}
			catch (TDSInvalidMessageException ime)
			{
				log.Error($"Server {_insideEP} sent invalid TDS message within valid TDS packets for {_outsideEP}",
				          ime);
			}
			catch (Exception e)
			{
				log.Error($"Error reading PreLogin response from server {_insideEP} for client {_outsideEP}", e);
			}

			return null;
		}

		private async Task ProcessAndForwardPreLoginResponse(TDSPreLoginMessage preLoginResponse)
		{
			// Set encryption flag to the appropriate value to turn encryption on given the flag in the initial PreLogin request
			preLoginResponse.Encryption = _encryptionSettingForClient;
			log.DebugFormat("Forwarding PreLogin response from {0} to {1} with Encryption = {2}",
			                _insideEP,
			                _outsideEP,
			                preLoginResponse.Encryption);

			// For strict clients the response has to travel inside the already established TLS session; for
			// TDS 7.x clients it goes out in the clear, because their TLS handshake has not happened yet.
			var clientStream = _isStrictClient ? (Stream)_outsideSSL : _outsideStream;
			await preLoginResponse.WriteAsPacketsAsync(clientStream,
			                                           _packetLength,
			                                           _spid,
			                                           overrideMessageType: TDSMessageType.TabularResult);
		}

		private async Task<TDSLogin7Message> ReadLogin7FromClient()
		{
			try
			{
				var cts = new CancellationTokenSource(30_000);
				var packetsFromClient = await TDSPacket.ReadAsync(_outsideSSL, cts.Token);
				var packetList = packetsFromClient as List<TDSPacket> ?? packetsFromClient.ToList();
				_spid = packetList[0].SPID;
				var message = TDSMessage.FromPackets(packetList);
				if (!(message is TDSLogin7Message login7))
				{
					log.ErrorFormat("Client {0} sent a {1} message when expecting a Login7 message",
					                _outsideEP,
					                message.MessageType);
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
					log.InfoFormat("Client {0} requested a user instance; denying login & dropping connection",
					               _outsideEP);
					await SendLogin7DeniedResponse("User instances not permitted.").ConfigureAwait(false);
					return null;
				}

				if ((login7.OptionFlags2 & TDSLogin7Message.OptionFlags2Enum.IntegratedSecurity) != 0)
				{
					log.InfoFormat("Client {0} requested integrated security; denying login & dropping connection",
					               _outsideEP);
					await SendLogin7DeniedResponse("Integrated Security not supported.").ConfigureAwait(false);
					return null;
				}

				if (null != login7.SSPI && 0 != login7.SSPI.Length)
				{
					log.InfoFormat("Client {0} requested SSPI; denying login & dropping connection", _outsideEP);
					await SendLogin7DeniedResponse("SSPI is not supported.").ConfigureAwait(false);
					return null;
				}

				if (null != login7.FeatureExt &&
				    login7.FeatureExt.Any(fe => fe.FeatureId == TDSLogin7Message.FeatureId.FedAuth))
				{
					log.InfoFormat("Client {0} requested federated authentication; denying login & dropping connection",
					               _outsideEP);
					await SendLogin7DeniedResponse("Federated authentication is not supported.").ConfigureAwait(false);
					return null;
				}

				return login7;
			}
			catch (EndOfStreamException)
			{
				log.InfoFormat("Client {0} closed the connection before sending a Login7 message", _outsideEP);
			}
			catch (TDSInvalidPacketException ipe)
			{
				log.Error($"Client {_outsideEP} sent invalid TDS data", ipe);
			}
			catch (TDSInvalidMessageException ime)
			{
				log.Error($"Client {_outsideEP} sent invalid TDS message within valid TDS packets", ime);
			}
			catch (TaskCanceledException tce)
			{
				log.Error($"Timed out reading Login7 from client {_outsideEP}", tce);
			}
			catch (Exception e)
			{
				log.Error($"Error reading Login7 from client {_outsideEP}", e);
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
				                              : _outsideSSL,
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
				TDSTabularDataMessage loginResponse = null;

				try
				{
					var packetsFromServer = await TDSPacket.ReadAsync(InsideTdsStream).ConfigureAwait(false);
					var packetList = packetsFromServer as List<TDSPacket> ?? packetsFromServer.ToList();

					var firstPacket = packetList[0];
					var firstPacketType = firstPacket.PacketType;
					if (firstPacketType != TDSMessageType.TabularResult)
					{
						log.ErrorFormat("Server {0} responded with a {1} message when expecting a Login response",
						                _insideEP,
						                firstPacketType);
						break;
					}

					loginResponse = (TDSTabularDataMessage)TDSMessage.FromPackets(packetList);
					var tokenList = loginResponse.Tokens as List<TDSToken> ?? loginResponse.Tokens.ToList();
					if (tokenList.All(t => t.TokenId != TDSTokenType.LoginAck))
					{
						// Server denied login. Log the error/info message(s) but forward only a generic login denied message to the client.
						var messageTokens = tokenList.OfType<TDSMessageToken>().ToList();
						log.ErrorFormat("SQL Server denied login with the following error messages:\r\n\t{0}",
						                messageTokens.Count == 0 ? "(none)" : string.Join("\r\n\t", messageTokens));
						break;
					}

					// Login was accepted, forward response to client
					await loginResponse
					      .WriteAsPacketsAsync(_encryptionSettingForClient == TDSPreLoginMessage.EncryptionEnum.Off
						                           ? (Stream)_outsideStream
						                           : _outsideSSL,
					                           _packetLength,
					                           _spid)
					      .ConfigureAwait(false);
					return true;
				}
				catch (EndOfStreamException)
				{
					log.InfoFormat("Server {0} closed the connection before responding to LOGIN7 for {1}",
					               _insideEP,
					               _outsideEP);
				}
				catch (TDSInvalidPacketException ipe)
				{
					log.Error($"Server {_insideEP} sent invalid TDS data for {_outsideEP}", ipe);
				}
				catch (TDSInvalidMessageException ime)
				{
					var payload = loginResponse?.DumpReceivedPayload("    ");
					payload = string.IsNullOrEmpty(payload) ? "<no payload>" : "\r\nMessage received:\r\n" + payload;
					log.Error($"Server {_insideEP} sent invalid TDS message within valid TDS packets for {_outsideEP}{payload}",
					          ime);
				}
				catch (Exception e)
				{
					log.Error($"Error reading Login response from server {_insideEP} for client {_outsideEP}", e);
				}
			} while (false);

			await SendLogin7DeniedResponse("Login denied");
			return false;
		}

		private async Task Connected()
		{
			_state = StateEnum.Connected;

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
			catch (Exception e)
			{
				log.Debug($"Error sending TLS close_notify to {_insideEP}", e);
			}
		}

		private async Task ForwardOutsideToInside()
		{
			try
			{
				var outsideStream = (_encryptionSettingForClient == TDSPreLoginMessage.EncryptionEnum.Off
					                     ? (Stream)_outsideStream
					                     : _outsideSSL);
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
								log.DebugFormat("Read TDS {0} packet of {1} bytes from {2} on {3}, forwarding to {4}",
								                tdsType,
								                packet.Length,
								                _outsideEP,
								                outsideStreamName,
								                _insideEP);
							await packet.WriteToStreamAsync(InsideTdsStream);
						}
						else if (SMPPacket.IsSMPPacketType(packetTypeBuffer[0]))
						{
							var smpType = (SmpPacketType)packetTypeBuffer[0];
							var packet = await SMPPacket.ReadFromStreamAsync(outsideStream, false, smpType);
							if (VerboseLogging)
								log.DebugFormat(
									"Read SMP (MARS) {0} packet of {1} bytes from {2} on {3}, forwarding to {4}",
									packet.Flags,
									packet.Length,
									_outsideEP,
									outsideStreamName,
									_insideEP);
							await packet.WriteToStreamAsync(InsideTdsStream);
						}
						else
						{
							log.ErrorFormat(
								"Unexpected message type {0:X2} received from {1} on {2} - killing connection.",
								packetTypeBuffer[0],
								_outsideEP,
								outsideStreamName);
							Close();
							return;
						}
					}
					else
						break;
				}

				log.DebugFormat("Closing _insideClient for Send to {0} and _outsideClient for Receive from {1}",
				                _insideEP,
				                _outsideEP);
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
				var outsideStream = (_encryptionSettingForClient == TDSPreLoginMessage.EncryptionEnum.Off
					                     ? (Stream)_outsideStream
					                     : _outsideSSL);
				bool flushAfterWrite = _encryptionSettingForClient != TDSPreLoginMessage.EncryptionEnum.Off;
				var packetTypeBuffer = new byte[1];
				Task flushTask = null;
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
								log.DebugFormat("Read TDS {0} packet of {1} bytes from {2} for {3}",
								                tdsType,
								                packet.Length,
								                _insideEP,
								                _outsideEP);
							if (null != flushTask)
							{
								await flushTask.ConfigureAwait(false);
								flushTask = null;
							}

							await packet.WriteToStreamAsync(outsideStream);
						}
						else if (SMPPacket.IsSMPPacketType(packetTypeBuffer[0]))
						{
							var smpType = (SmpPacketType)packetTypeBuffer[0];
							var packet = await SMPPacket.ReadFromStreamAsync(InsideTdsStream, false, smpType);
							if (VerboseLogging)
								log.DebugFormat("Read SMP (MARS) {0} packet of {1} bytes from {2} for {3}",
								                packet.Flags,
								                packet.Length,
								                _insideEP,
								                _outsideEP);
							if (null != flushTask)
							{
								await flushTask.ConfigureAwait(false);
								flushTask = null;
							}

							await packet.WriteToStreamAsync(outsideStream);
						}
						else
						{
							log.ErrorFormat(
								"Unexpected message type {0:X2} received from {1} for {2} - killing connection.",
								packetTypeBuffer[0],
								_insideEP,
								_outsideEP);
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

				log.DebugFormat("{0} _outsideClient for Send to {1} and _insideClient for Receive for {2}",
				                flushAfterWrite ? "Flushing _outsideSSL and closing" : "Closing",
				                _insideEP,
				                _outsideEP);
				if (flushAfterWrite)
					_outsideSSL.Flush();

				if (_isStrictClient)
				{
					// Strict clients treat a bare TCP FIN without a TLS close_notify as truncation. The 7.x
					// path cannot do this because its SslStream is layered over the packet adapter.
					try
					{
						await _outsideSSL.ShutdownAsync().ConfigureAwait(false);
					}
					catch (Exception e)
					{
						log.Debug($"Error sending TLS close_notify to {_outsideEP}", e);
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
