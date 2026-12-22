* **portmapper:** `Client::set_upnp_enabled(false)` now aborts any in-flight UPnP create,
  ignores late UPnP probe results, withdraws any active UPnP mapping, and schedules cleanup for
  orphaned UPnP rules without bumping `generation` or disturbing in-flight NAT-PMP/PCP probes
  or mappings.
