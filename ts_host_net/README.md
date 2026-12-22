# ts_host_net

Host route + DNS programming for TUN transport mode.

The single host-integration chokepoint (the host-side analogue of
`ts_forwarder`'s `RealDialer`): it programs the routing table and system
resolver, and reverses them on teardown. It has Linux, macOS and Windows backends. Routes are IPv4
and IPv6, and nameservers are IPv4 only. The Windows backend routes only
tailnet addresses.
