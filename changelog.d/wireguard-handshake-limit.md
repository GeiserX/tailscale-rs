* **tunnel:** A handshake initiation counts as load only if its `mac1` is valid. A node asks for cookies when
  many such initiations wait at the same time, or when they take up much of its time. Otherwise a peer
  connects at its first try.
* **tunnel (breaking):** The cookie that a node under load gives to a peer is now good only on the way that
  the peer asked for it: one UDP address, one session of a peer relay, or one DERP region. Before, it was
  good on every way to the node. A peer that changes its way gets a new cookie. The node also sends the
  cookie back on that same way. Before, it used its own best way to the peer, so a peer that did not
  receive there could not connect while the load lasted. `Endpoint::recv_from` and the interfaces that
  lead to it take the way of a datagram, and return cookies apart from the other packets. UPGRADING.md
  has the list.
* **magicsock:** With IPv6 on, an IPv4 address that is written as an IPv6 address (`::ffff:a.b.c.d`) now has to
  pass the same checks as the plain IPv4 address before the node sends to it as a peer relay or as an
  endpoint of a peer.
