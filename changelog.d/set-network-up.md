* **device:** new `Device::set_network_up` for a program with its own link monitor. While it reports
  that the host has no network, the control client pauses, no DERP relay is dialed and health shows
  `network-status`. A loss reported before the node has started holds back the first dial
  too. The network counts as up until the program says otherwise. With `Config::network_monitor` on,
  the built-in monitor is the only reporter, and the call fails with
  `InternalErrorKind::NetworkMonitorActive`.
  **Breaking:** `ts_runtime::ErrorKind`, which can be matched exhaustively, has the new
  `NetworkMonitorActive`. Add an arm for it.
