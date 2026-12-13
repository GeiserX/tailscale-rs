* **runtime:** The tunnel is withdrawn while this node's key is expired, while it re-authenticates
  automatically, and while control reports the node removed. Every tunnel peer and every outbound
  route is dropped, so once the withdrawal is applied no tunnel packet is encrypted for or accepted
  from a peer (a packet already handed to UDP or DERP may still leave). A login URL on a live key
  leaves the tunnel up. The runtime also judges its own key's expiry on a timer, so a key that
  expires between two maps withdraws the tunnel without waiting for control. Only a control map
  that carries a live self node restores the tunnel, under the key that map names. A peer whose
  key expired while a snapshot waited is no longer installed from it.
