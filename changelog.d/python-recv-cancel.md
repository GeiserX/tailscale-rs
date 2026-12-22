* **python:** Cancelling `TcpStream.recv` or `FunnelStream.recv` no longer loses bytes: the next
  `recv` gets them. **`TcpStream.recv` now returns a plain awaitable instead of an
  `asyncio.Future`,** and starts reading when it is awaited. `await`, `asyncio.wait_for`,
  `asyncio.gather` and `asyncio.ensure_future` take it as before. Wrap it in
  `asyncio.ensure_future` to call future methods such as `cancel`, to read in the background, or to
  pass it to `asyncio.wait`.
