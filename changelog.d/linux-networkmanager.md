* **linux:** In TUN mode, MagicDNS now works with NetworkManager 1.26.0 to 1.26.5 and systemd-resolved.
  These versions overwrite what a node tells systemd-resolved, so the node now gives its settings to
  NetworkManager, as Go's `tailscaled` does. This needs `nmcli`.
