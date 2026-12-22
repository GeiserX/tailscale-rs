* **host networking:** Turning netfilter off, or shutting down, now removes our hooks
  even when a rule of the administrator still jumps to one of the `ts-*` chains. Only
  that chain stays, and it is empty.
