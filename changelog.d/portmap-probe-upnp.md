* **portmapper:** Check UPnP-IGD with the one-shot probe: `exit_node --portmap-probe
  --portmap-proto upnp` (`ProbeOptions::upnp`) finds the router, maps a test port, can hold it,
  and deletes it. It exits with an error when the router did not confirm that a rule is gone, or when the lease ended before the hold. It
  cannot see a rule that the router installs after the last check, and such a rule can stay.
  **Breaking:** `ProbeOptions` has the new field `upnp`.
