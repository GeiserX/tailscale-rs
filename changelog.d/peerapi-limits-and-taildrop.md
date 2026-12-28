* **peerapi:** Concurrent PeerAPI requests are now capped per node by stable node ID within a
  shared global limit, connections from unknown sources are closed immediately on accept, header
  reads time out if they stall, and Taildrop uploads use an idle timeout instead of a fixed total
  cutoff so active or pausing uploads finish cleanly while stalled connections release their slots.
* **peerapi:** Browser-like PeerAPI requests now receive `Content-Security-Policy`,
  `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff` response headers.
* **peerapi:** Per-address ownership generations are tracked on live owners across view updates so
  PeerAPI aborts open requests even when an address moves to another peer and returns between
  observed views.
* **taildrop:** Incoming `PUT /v0/put/<name>` uploads now accept `Transfer-Encoding: chunked`
  without `Content-Length`, deduplicate identical waiting files by size and SHA-256 instead of
  creating numbered copies, create and recreate the receive directory with mode `0700` on Unix
  without altering existing directories, and refuse final-component reparse points atomically on
  Windows while still allowing a symlink at the receive root.
