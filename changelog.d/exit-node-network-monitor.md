* **runtime, exit_node:** On Linux and macOS, the userspace exit-node example built with the
  `network-monitor` feature now recovers direct paths and refreshes the implicit host DNS
  resolver automatically. An explicit `--exit-dns` stays fixed.
  `Device::set_exit_node_dns` updates the host resolver for new redirected DNS flows and
  peerAPI DoH requests without restarting the device. Existing flows keep their sockets.
