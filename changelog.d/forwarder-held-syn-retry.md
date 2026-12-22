* **forwarder:** When the engine loses the first packet of a forwarded connection before its
  listener is up, the peer's next attempt starts over. Before, every retry was ignored for up to 30
  seconds.
