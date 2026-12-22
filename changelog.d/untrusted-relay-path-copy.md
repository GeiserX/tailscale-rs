* **runtime:** While a peer-relay path that is no longer trusted is checked again, each packet goes
  to the last relay address and, when the peer has a DERP route, over DERP too, as Go does, until a
  path is trusted again or the address is cleared.
