* **dns:** With an exit node in use and LAN access on, a question to a DNS server on the local network now
  leaves by the interface that the routes of the host lead to. Before, the node took the interface from its
  source address, and that can be another one.
  * If two interfaces have the same address and subnet, the node now asks the server where the route leads.
    Before, it did not ask. This is new on Linux and macOS, not on Windows.
  * **Before you upgrade:** a host with a routed bridge, a point-to-point link or two cards in one network can
    get no answer from its local DNS server where it got one before. That is so if the route to the server
    leads through an interface with no address, with the address of another one, or outside the subnet of the
    server. On Windows it is so if two interfaces that are up have the address that the host uses for the
    server. The log names the server, the interface and the reason, for a server over HTTPS only at the level
    `debug`.
  * `ts_netns::interface_of_route` is new for Linux and macOS. It needs no root rights.
