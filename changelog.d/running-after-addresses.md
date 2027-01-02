* **state:** A node shows `Running` only when its userspace network stack has the addresses of the network map.
  Before, a node that came back after a removal could show it a moment too early with Headscale 0.29, and a dial at
  that moment failed with `BadSocketHandle`. With Tailnet Lock a program may see `Running` later than before: a map
  that waits for the lock's first sync also holds the state back, for about 90 seconds at most when control is slow
  or does not answer. In TUN mode, the interface of the system can still get the addresses a moment after `Running`.
* **tailnet lock:** A panic in the sync of Tailnet Lock counts as a failed sync. Before, the maps that waited for that
  sync never went out.
