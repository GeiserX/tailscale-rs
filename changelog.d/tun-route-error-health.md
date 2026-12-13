* **runtime:** Keep installed TUN host routes (including exit-node `0.0.0.0/0` and `::/0`) when a
  peer-update route apply fails, retry on the next peer update or link change, and report host
  route apply failures in status health until the next successful apply.
