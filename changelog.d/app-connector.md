* **app connector:** A node with `advertise_app_connector` now also learns the IPv6 addresses of its apps and
  advertises them. It can also advertise the 4via6 routes of the tailnet policy. Before, it learned IPv4 addresses
  only.
  * `Device::app_connector_route_info` gives what it has learned, and `Device::watch_app_connector_routes` tells
    when that changes. Store it and set the new `Config::app_connector_initial_routes` at the next start: the
    routes are then there before a peer asks for a name again.
  * `Device::advertised_routes` gives all routes that the node advertises now.
  * It no longer advertises link-local and reserved addresses, also if the policy or a DNS answer names them. A
    route from the policy that contains such a range is refused as a whole. A 4via6 route must be at least a `/96` and
    have a site ID of at most 65535. From DNS answers, it no longer learns addresses of the tailnet.
  * When many names are learned at once, it sends control at most about four updates in a second.
* **relay server:** `RelayServerStatus` has two new fields. `last_error` has the error if the server could not
  open its port, and `disabled_by_control` tells that control keeps it off.
