* **runtime:** MagicDNS maps hyphenated 4via6 names (`<ipv4-with-hyphens>-via-<site-id>`, bare or
  with a label under `.ts.net` or `.tailscale.net`) to `fd7a:115c:a1e0:b1a::/64` IPv6 addresses for
  `AAAA` and `ANY` queries, and returns `NODATA` for `A` queries, matching Go tailscaled.
