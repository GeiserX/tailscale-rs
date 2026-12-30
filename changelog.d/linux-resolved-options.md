* **linux:** With systemd-resolved, the node turns LLMNR, multicast DNS, DNSSEC and DNS over TLS off for
  its own interface, and it empties the DNS cache after a change. Before, MagicDNS names could fail on a
  host that requires DNSSEC or DNS over TLS, and old answers could stay for a while. It sets all of this
  again when systemd-resolved restarts, because versions before 252 do not keep the setting for TLS.
