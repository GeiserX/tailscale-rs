* **linux:** With `NetfilterMode::On`, the firewall of the host lets in the UDP port of WireGuard, and
  follows it when it changes. Before, a host that drops incoming traffic by default stopped direct
  connections that a peer started, and more traffic went through DERP. A firewall that drops the packet
  in an nftables chain of its own still does, so it needs a rule for the port itself. As in Go, this rule
  comes before the other rules of the `INPUT` chain, so a later rule there cannot drop these packets. To
  decide the order yourself, use `NetfilterMode::NoDivert`. The node then fills its chains but adds no
  jumps and no connection mark rules, so add the jumps to `ts-input`, `ts-forward` and `ts-postrouting`
  that you need.
