* **runtime:** A node asks the STUN servers for its public address as soon as it has a peer. Before,
  the first request came after 20 seconds, and traffic stayed on DERP until then.
