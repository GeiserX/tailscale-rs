* **tailscale:** TCP and UDP dials now resolve extra records, search names and split DNS
  through tailnet DNS after a peer lookup misses. They never use the host resolver.
