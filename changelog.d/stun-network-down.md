* **runtime:** While the network is down, a node sends no STUN requests and keeps the public address
  it knows. When the network is back, it asks the STUN servers at once, also when the program only
  calls `Device::set_network_up`.
