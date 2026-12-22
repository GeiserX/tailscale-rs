* **runtime:** MagicDNS answers reverse lookups (`PTR`) for tailnet IPv6 addresses with the name of
  the node. The address of a DNS record from control gets the name of that record. A reverse name in
  the tailnet ranges, IPv4 or IPv6, never goes to another DNS server, whatever the query type. This
  includes incomplete names and names of a whole range. Reverse names of other IPv6 addresses now go
  to the configured DNS servers, as in Go. Before, they were `NXDOMAIN`.
