* **linux:** In TUN mode, MagicDNS now works on hosts where openresolv manages `/etc/resolv.conf`. The
  node registers its settings there as exclusive, as Go's `tailscaled` does. It passes names outside the
  tailnet on to the DNS servers that openresolv has from others, also after a new DHCP lease.
