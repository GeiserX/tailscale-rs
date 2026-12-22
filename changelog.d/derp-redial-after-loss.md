* **runtime:** After a failed dial or a lost connection, a DERP region that is not home now redials
  with backoff until a minute has passed since the last send through it, as Go does. It used to wait
  for the next packet, and until then a peer whose home is that region could not reach this node.
  Received packets no longer hold such a connection open; only sends do. A loss of the network ends
  the redials, and no DERP region is dialed until the network is back.
* **runtime:** A new packet for a DERP region that is waiting to redial ends the wait, at most twice a
  second. A connection that is lost right after its handshake is redialed no faster than that.
* **runtime:** While a DERP region cannot send, it queues the newest 32 packets, as in Go. The queue
  had no limit, so a busy sender to a region that could not be dialed used more and more memory. New:
  `ts_dataplane::drop_oldest` and `DataPlane::new_drop_oldest_underlay_transport`.
