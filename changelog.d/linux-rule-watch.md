* **linux:** The node sees over netlink when another program deletes its policy routing rules. If that
  connection fails, the node now opens it again and checks its rules. Before, it wrote one warning and
  never looked again. Until the connection is back, the node checks its rules at least every 10 seconds
  or so. A deleted rule can be missing for that long, and tailnet and exit node traffic can go around the
  tunnel in that time. Go goes on reading after an error too, but it does not restore a rule whose
  deletion it missed.
