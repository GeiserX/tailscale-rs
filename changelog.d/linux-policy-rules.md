* **linux:** A node with a TUN device puts its policy routing rules back when another program deletes
  them, as systemd-networkd does when it restarts. Before, tailnet and exit node traffic could go around
  the tunnel until the node restarted.
