* **python:** Cancelling `TcpStream.recv`, `FunnelStream.recv`, `TcpListener.accept` or
  `UdpSocket.recvfrom` no longer loses bytes, a connection or a datagram: the next call gets them.
  **`TcpStream.recv`, `TcpListener.accept` and `UdpSocket.recvfrom` now return a plain awaitable
  instead of an `asyncio.Future`,** and start when they are awaited. `FunnelStream.recv` and
  `FunnelListener.accept`, which are new, return one as well. `await`, `asyncio.wait_for`,
  `asyncio.gather` and `asyncio.ensure_future` take it as before. Wrap it in
  `asyncio.ensure_future` to call future methods such as `cancel`, to run it in the background, or
  to pass it to `asyncio.wait`.
