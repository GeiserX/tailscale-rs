* **runtime:** `file_targets` lists a peer owned by another user only when the packet filter
  grants it the `https://tailscale.com/cap/file-sharing-target` peer capability, from any of
  its addresses, as Go `PeerHasCap` does. It used to read a node attribute control never sets
  for this, so such peers were missing. `Node::is_file_sharing_target` is deprecated.
