* **forwarder:** A route that you stop to advertise now ends the open connections that it carried, and those
  that are still being made, also while control cannot be reached. This is so for
  `Device::set_advertise_routes` and `Device::set_advertise_exit_node`. Before, they went on. Connections that
  another advertised route covers go on.
