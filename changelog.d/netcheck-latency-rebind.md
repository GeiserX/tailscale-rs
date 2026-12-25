* **netcheck:** Breaking. The latency of a DERP region no longer includes the time that a probe waits
  for a new socket. Before, a measurement during a rebind could give a home region that is not the
  fastest. `ts_netcheck::ProbeReply` and `ts_magicsock::NetcheckReply` have the new field `sent`.
