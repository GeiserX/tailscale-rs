* **host_net:** `HostDns` has a new `search_domains` field, and `match_domains` now holds only
  routing-only suffixes. Set search domains in `search_domains`; a struct literal must add the
  field (or use `..Default::default()`). On Linux a match domain is installed routing-only
  (`~domain`), so split-DNS suffixes no longer expand bare names. With MagicDNS on, the runtime
  also routes the MagicDNS suffix and the tailnet reverse zones (`64.100.in-addr.arpa` to
  `127.100.in-addr.arpa`, `0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa`) to MagicDNS. `HostDns::is_withdrawal`
  and `tailnet_reverse_zones` are new.
