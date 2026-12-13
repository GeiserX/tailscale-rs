* **magicsock:** On Apple platforms, the opt-in connected UDP send path now updates its
  packet and byte counters once per batch. A partial send counts only the datagrams sent.
  The existing per-packet fallback still accounts for retries.
