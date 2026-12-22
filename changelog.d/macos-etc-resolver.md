* **host_net:** On macOS, split DNS now writes one file per match domain in `/etc/resolver`, as Go
  does, so the tailnet reverse zones work next to any number of domains. Before, a list of more
  than 99 domains lost them. A file in that directory that this crate did not write is never
  changed, so a domain with an administrator's file keeps that resolver. A search domain only
  expands bare names on macOS now. List it in `HostDns::match_domains` too if MagicDNS must answer
  it. The new `clean_up_dns` removes what a crashed process left, and the runtime calls it when a
  TUN node starts.
* **host_net:** `HostDns` accepts domains with an underscore, such as `_msdcs.corp.example`. The
  runtime now skips an invalid domain from control, reports it as a DNS health warning and applies
  the others. Before, one invalid domain left the host without the new DNS settings. The new
  `HostDns::drop_invalid_domains` does the same for direct callers.
