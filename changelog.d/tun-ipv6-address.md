* **host-net, runtime:** On Linux and macOS, a TUN node now puts its tailnet IPv6 address on the
  interface, as `tailscaled` does, so the host can use IPv6 inside the tailnet. This does not depend
  on `enable_ipv6`, which now only covers IPv6 outside the tunnel and the userspace netstack. Programs
  that listen on `[::]` become reachable from peers over IPv6, under the same access rules as IPv4.
  To keep the address off on Linux, turn off IPv6 on the interface with `sysctl`.
  * **Breaking:** `ts_host_net::HostNetError` has a new variant, `Address`. The new method
    `routes_in_place` tells whether the routes went in all the same.
