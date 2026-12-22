# ts_portmapper

Ask the LAN gateway for an inbound UDP mapping with NAT-PMP (RFC 6886), PCP (RFC 6887) or UPnP-IGD, so peers
behind hard NATs can reach this node directly. Modelled on Go Tailscale's `net/portmapper`.

Every packet goes through `GatewayCap`: NAT-PMP and PCP go only to port 5351 of a validated private,
on-link gateway, sockets are bound to the host's own address and, where the OS allows it, its
interface, and a policy is checked before each send. UPnP-IGD first looks for the
router with SSDP on port 1900, at the gateway and at the LAN multicast address. Its HTTP requests then
go only to the gateway.
