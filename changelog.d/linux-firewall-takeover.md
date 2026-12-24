* **linux:** With firewall management off, a node no longer empties `ts-*` chains that another program
  made. It removes only the ones that it knows to be its own: their rules carry its comment, or its hook
  is the only rule that jumps to them. Chains that a crash left in nodivert mode have no comment, so
  they stay. Remove them by hand, or start the node once with firewall management on.
* **linux:** When a node changes from iptables (the nf_tables variant) to native nftables, the rule that
  drops spoofed tailnet addresses has no gap. The new rules replace the old ones of a table in one
  transaction. If it fails, the old ones stay.
