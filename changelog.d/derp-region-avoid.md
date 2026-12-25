* **netcheck:** Breaking. A node without UDP no longer measures a DERP region that control marks with
  the old `Avoid` flag, so such a region no longer becomes its home that way. The captive portal
  check does not use the servers of the region either. `ts_derp::RegionInfo` has the new field
  `avoid`.
