* **device:** A route check now counts a router that answers only through DERP as reachable, as
  Go does. Before, `Device::route_check` and `Device::route_check_probe` left it out.
