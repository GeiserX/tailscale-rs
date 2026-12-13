* **runtime:** Report a failed TUN host route update in `Status::health` until the next update
  succeeds, as Go reports router health. A route that cannot be deleted counts as a failure too:
  `HostNet::apply_routes` returns the new `HostNetError::RouteCleanup` with the new routes in place,
  and the next update deletes the old route again.
  Breaking: `HostNetError` has a new variant, so an exhaustive `match` on it needs a new arm.
