* **linux:** A node with a TUN device puts its policy routing rules back when another program deletes
  them, as systemd-networkd does when it restarts. Before, tailnet and exit node traffic could go around
  the tunnel until the node restarted.
* **linux:** When IPv6 comes up on the TUN interface and its policy rules cannot go in, the node now says
  so and tries again, also without an exit node.
