* **linux:** On a TUN interface that outlives the node, IPv4 addresses outside the Tailscale ranges stay
  when the node starts. The ones of its Tailscale Services stay too. Before, the node removed them all.
  Every other address in the Tailscale ranges still goes, whoever put it there. The node cannot tell it
  from one that an earlier node left.
