* **linux:** In TUN mode, MagicDNS now works on hosts where Debian's `resolvconf` manages
  `/etc/resolv.conf`. The node gives its settings to that program, as Go's `tailscaled` does. It passes
  names outside the tailnet on to the DNS servers that the program has from others, also after a new DHCP
  lease. The script that this needs in `/etc/resolvconf/update-libc.d` goes away when the node stops.
