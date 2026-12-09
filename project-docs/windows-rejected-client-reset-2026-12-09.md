# Windows: rejected clients see a connection reset instead of EOF

- [x] Reproduce the close semantics behind the failure with a socket-level probe
- [x] Fix the rejection path so a dropped client always sees an orderly end of stream
- [x] Build clean and run the non-Docker test suite
- [ ] Confirm the fix on a Windows host

## Symptom

`TestRequireClientTds8RejectsTds7Client` passes on macOS but failed on Windows with:

```
Assertion failed. Expected exception of exact type EndOfStreamException but caught IOException.
actual exception: System.IO.IOException: Unable to read data from the transport connection:
An existing connection was forcibly closed by the remote host..
   ---> System.Net.Sockets.SocketException (10054): An existing connection was forcibly closed by the remote host.
     at TDSProtocol.TDSPacket.ReadAsync(Stream stream, CancellationToken cancellationToken) ... TDSPacket.cs:line 125
```

The proxy log is otherwise healthy: it detects the 7.x client, logs `requireClientTds8 is set, dropping connection` and closes. So the rejection logic is right, and the disagreement is about how the socket is closed.

## Cause

`TDSPacket.ReadAsync` already maps a zero-byte read to `EndOfStreamException` (line 125-127), so the client only sees `IOException`/`WSAECONNRESET` when the socket is torn down with a reset rather than a FIN.

`StartClientHandshake` decides whether to reject a client by *peeking* the first byte with `SocketFlags.Peek`, which deliberately leaves the byte — and with it the rest of the client's PRELOGIN — in the receive buffer. It then returned `false`, and the `finally` in `ProcessConnection` called `Close()`, which closes the socket with that data still unread. Winsock documents that `closesocket()` on a socket with unread data sends RST rather than FIN; the peer's pending read then fails with `WSAECONNRESET` ("An existing connection was forcibly closed by the remote host") instead of returning end of stream.

macOS did not show it because the BSD stack there is more forgiving for the small 44-byte PRELOGIN this test sends. A socket-level probe confirmed the underlying rule is not Windows-specific: a plain `close()` with unread data produced `ECONNRESET` on macOS too, while `shutdown(SHUT_WR)` before closing produced a clean EOF. Windows simply hits that path with a much smaller unread buffer.

## Fix

`TDSConnection.RejectUnreadClientAsync` now runs before the rejection returns:

- `Shutdown(SocketShutdown.Send)` sends the FIN first, so the client learns immediately that no PRELOGIN response is coming, and the socket is left in a state where the subsequent close cannot reset the connection.
- The receive buffer is then drained (bounded to 250 ms) so the socket closes empty on every platform.
- The drain is best-effort: a client that has already gone, or one that keeps writing, cannot hold the connection open or fail the drop.

Only the `requireClientTds8` rejection needed this, because it is the only path that rejects a client while its opening message is still queued. The other exits either have no unread client data (the `sa` quick-exit happens after LOGIN7 has been consumed) or already end the session through `Close()` after normal processing.

## Verification

- `dotnet build src/TDSProxy.sln` → Build succeeded, `0 Warning(s)`, `0 Error(s)`.
- `dotnet test src/TDSProxy.sln` (excluding the Docker-backed SQL Server classes) → 62/62 passing: `TDSProtocolTests` 41, `TDSProxyTests` 21.
- Socket probe on macOS, closing a socket with unread data: plain close → `ECONNRESET` (errno 54); `shutdown(SHUT_WR)` then close → `EOF`; `shutdown` + drain + close → `EOF`.
- `TestRequireClientTds8RejectsTds7Client` still asserts `ThrowsExactlyAsync<EndOfStreamException>`, so the strict expectation is unchanged — it is the proxy that now guarantees it on every platform.

## Follow-up

Re-run the suite on the Windows host to confirm; the test that failed there is `TestRequireClientTds8RejectsTds7Client`.
