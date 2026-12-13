* **runtime, exit_node:** Build with the `network-monitor` feature and pass `--network-monitor`
  to the userspace exit-node example to recover direct paths and refresh the implicit host DNS
  resolver after network changes. An explicit `--exit-dns` stays fixed.
  `Device::set_exit_node_dns` updates the host resolver for new redirected DNS flows and
  peerAPI DoH requests without restarting the device. Existing flows keep their sockets.
