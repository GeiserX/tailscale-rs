* **host-net, runtime:** On Linux and macOS, a TUN node with an IPv6 address now registers
  `fd7a:115c:a1e0::53` with the OS next to `100.100.100.100`, as Go does. Control can turn this off
  with the `force-register-magicdns-ipv4-only` attribute.
  * **Breaking:** `ts_host_net::HostDns::nameservers` is now a `Vec<IpAddr>`. Add `.into()` to an
    `Ipv4Addr`.
