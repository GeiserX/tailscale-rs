* **status:** `StatusNode` gains `primary_routes`, `location` and `active` (Go
  `PeerStatus.PrimaryRoutes`, `Location` and `Active`). Code that builds a `StatusNode` with a
  struct literal must set the three new fields (`Vec::new()`, `None`, `false` keep the old
  meaning). `tailscale::Location` is the new owned location type.
