* **runtime:** While the network is down, a node keeps the public address it knows and stops the STUN
  requests that look for it. A network check that the program starts still sends its own. When the
  network is back, the node asks the STUN servers at once, also when the program only calls
  `Device::set_network_up`.
