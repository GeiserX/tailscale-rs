* **runtime:** The PeerAPI and WhoIs name the peer whose packets the tunnel takes from an address. They could
  name another one if control gave one address to two peers, or if a route covered the address of an
  expired peer. If the peer that sends from an address does not have it, WhoIs finds nobody.
  MagicDNS gives the name of a live peer before the name of an expired one that has the same address.
