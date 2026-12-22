* **host_net:** Two TUN nodes on one Mac no longer remove each other's DNS settings. Every resolver
  file and `scutil` key now names the interface of its node, and a node removes only its own and
  those of nodes that no longer run. A node that runs holds a lock in `/var/run/tailscale-rs`. When
  both want the same domain, the first one keeps it. The search domains file is now
  `utunN.search.tailscale`. A node that stops waits up to 30 seconds for a change by another process,
  on a thread of its own, and `Device::shutdown` waits for that within its timeout. The new
  `tailscale::clean_up_dns` (feature `tun`) removes what a crashed node left. An older version on the
  same Mac still removes these settings, and loses its own, so update all nodes on a Mac together.
