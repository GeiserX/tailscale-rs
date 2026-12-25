* **linux:** In TUN mode, MagicDNS now works on hosts that do not use systemd-resolved, such as most
  containers. The node writes `/etc/resolv.conf` and keeps the file from before in
  `/etc/resolv.pre-tailscale-backup.conf`, as Go's `tailscaled` does. It passes names outside the tailnet
  on to the DNS servers from that file, and puts the file back when it stops. After a crash, the next
  start in TUN mode or a call to `tailscale::clean_up_dns` puts it back.
