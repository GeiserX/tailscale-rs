* **windows:** A node in TUN mode on Windows can now use an exit node and accept subnet routes. Before,
  a config with one of them did not start. The exit node only routes: it has no firewall that stops
  traffic around it. `docs/caveats.md` lists what can leave outside the exit node. A peer relay server
  on such a node sends its own traffic outside the tunnel.
