* **linux:** If only a part of the firewall rules can go in when a node starts, that part now stays until
  the next try completes it, as long as the routes went in. Before, the node took it out again, together with the rule that drops spoofed
  tailnet addresses, while its routes were already in use.
