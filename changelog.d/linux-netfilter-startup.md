* **Linux:** If netfilter setup fails, the TUN interface, routes and DNS can still
  come up. Health warnings now name the missing firewall command. Once `nft` or
  `iptables` is installed, the next retry uses it.
