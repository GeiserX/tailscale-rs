* **macos:** A node in TUN mode starts when a peer advertises the subnet of a network that the Mac is on.
  Before, macOS refused that one route, all the others were rolled back, and the node stopped. The
  subnet now uses the local network, and goes into the tunnel once the Mac has left. A subnet that is
  in the tunnel already stays there when the Mac joins such a network.
* **macos:** Removing an accepted subnet, or stopping the node, no longer deletes a route for the same
  subnet that belongs to another interface.
* **host-net:** The trait `HostNet` has the new method `routes_follow_lan`, with a default. It says
  whether the host refused a subnet, so that the routes must be applied again on another network.
