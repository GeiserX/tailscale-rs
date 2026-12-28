* **runtime:** MagicDNS treats only this node's own tailnet suffix as a local zone, not every
  control-pushed search domain. Names under custom search domains now go to split-DNS routes or
  default resolvers instead of returning NXDOMAIN. An exact control route for the MagicDNS suffix
  replaces the local zone, while local zones take precedence over longer routes below them,
  matching Go tailscaled.
