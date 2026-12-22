* **control:** A register request now carries the node's `NetInfo` (home DERP region, DERP
  latencies, UDP and NAT facts), as every map request does and as Go `doLogin` does. A
  re-register after a reconnect no longer leaves control without them. A hosted-service change
  that leaves `ServicesHash` unchanged no longer sends a Hostinfo update.
