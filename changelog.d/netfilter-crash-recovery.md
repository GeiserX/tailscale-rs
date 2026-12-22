* **host networking:** A Linux TUN node that starts after a crash now takes over the
  `ts-*` netfilter chains the earlier process left, instead of failing because they
  exist. Each table changes in one step, so the old rules and the new ones are never
  active together. Our hooks carry the comment `ts-host-net`, and a rule without it is
  never removed.
