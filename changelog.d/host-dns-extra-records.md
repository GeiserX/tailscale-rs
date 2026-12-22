* **runtime:** In TUN mode with split DNS, the host now resolves the tailnet's custom DNS records
  whose names are outside its split-DNS domains, as `tailscaled` does. Before, the host sent those
  names to its own resolvers, which do not know them. MagicDNS now answers for such a record's whole
  zone: a type without a record gets an empty answer, and an unknown name below it does not exist.
* **runtime:** Custom DNS records, split-DNS routes, global resolvers and the full names of nodes now
  work when the tailnet has MagicDNS off, as in `tailscaled`. Before, the engine refused every query
  and left the host's DNS alone.
* **runtime:** MagicDNS now uses the tailnet's global resolvers before its fallback resolvers, and the
  fallback resolvers only with an exit node selected, as `tailscaled` does. In TUN mode, global
  resolvers that the node cannot reach through the tailnet are a health warning, and the host keeps
  its own resolver.
* **runtime:** MagicDNS answers every query type for a name that has an address in the tailnet, and
  never sends such a name to an upstream resolver. A query of type `ANY` gets the address.
