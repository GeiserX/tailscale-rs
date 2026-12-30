* **linux:** When another program replaces `/etc/resolv.conf`, for example after a new DHCP lease, a node in
  TUN mode sets it again and passes names outside the tailnet on to the new DNS servers. If a program
  replaces the file ten times in a row, the node leaves it alone and gives a health warning, as Go's
  `tailscaled` does.
