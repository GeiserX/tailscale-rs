* **dataplane, runtime, device:** ICMP pings now inject raw ICMPv4/ICMPv6 echo requests
  directly into the dataplane and match echo replies via `DataPlane::icmp_echo_response_hook`
  with drop-guarded waiters, matching Go's `userspaceEngine.sendICMPEchoRequest` and
  `tstun.Wrapper.OnICMPEchoResponseReceived`. Both control ICMP pings and `Device::ping` now
  work in TUN mode as well as userspace netstack mode, and over IPv6 as well as IPv4.
