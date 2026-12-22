* **dataplane, runtime:** Added end-to-end TSMP ping support (IPv4 and IPv6), matching Go's
  `userspaceEngine.sendTSMPPing` and `tstun.Wrapper.injectOutboundPong`. Inbound TSMP pings
  that pass source attribution, inbound destination routing, and the packet filter's pre-rules
  are answered with a single TSMP pong carrying this node's PeerAPI port (IPv4) or 0 (IPv6);
  outbound TSMP pings are injected into the dataplane and matched to their pongs with
  drop-guarded waiters.
