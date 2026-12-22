* **health:** A host whose network links are all down now reports the `network-status`
  warning ("Network down", visible after 5 seconds), as Go does. While it is raised, the
  `not-in-map-poll` and `dns-set-os-config-failed` warnings that depend on it stay hidden.
  `HealthTracker::set_any_interface_up` and the `NETWORK_STATUS` warnable are new.
