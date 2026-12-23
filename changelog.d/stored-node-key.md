* **tsnet:** The LocalAPI status has `HaveNodeKey` as soon as a node starts on a stored key, and no
  longer after a logout, as in Go.
* **tsnet:** `Server::loopback`, `Server::local_client`, `Device::loopback` and
  `Device::http_connector` no longer need a netmap, so a program can read the login state from the
  LocalAPI. A connection fails with `Error::NotConnected` until the node has a netmap.
