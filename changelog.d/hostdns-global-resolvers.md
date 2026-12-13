* **host-net, runtime:** In TUN mode, MagicDNS becomes the primary host resolver on Linux and macOS when control sends global resolvers or the exit node handles DNS, and keeps the search domains. An exit node's DNS proxy now also answers names when control sends no resolver.
  Embedders that drive `ts_host_net` directly ask for a primary resolver with a
  `ts_host_net::PRIMARY_RESOLVER_DOMAIN` entry in `HostDns::match_domains`; an empty scope still
  withdraws.
