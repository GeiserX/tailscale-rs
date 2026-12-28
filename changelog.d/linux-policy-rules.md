* **linux:** A node with a TUN device puts its policy routing rules back when another program deletes
  them, as systemd-networkd does when it restarts. Before, tailnet and exit node traffic could go around
  the tunnel until the node restarted.
* **linux:** IPv6 can come up on the TUN interface while its policy rules cannot go in. The node now says
  so and tries again, also without an exit node.
