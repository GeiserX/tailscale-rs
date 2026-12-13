* **host_net:** On macOS, a route the system refuses is now treated as a failure. `route(8)`
  exits 0 when it cannot add a route that already exists, so such a route was recorded as ours.
  Removing it later deleted the route that was there first, such as the LAN route of Wi-Fi or
  Ethernet. A refused LAN route now stays local; a refused tunnel route fails the apply.
