* **tsnet:** The LocalAPI status has `HaveNodeKey` as soon as a node starts on a key that control
  accepted before, and no longer after a logout, also after a restart. The stored identity
  now says whether control accepted its key. One from an earlier version does not, so there
  `HaveNodeKey` stays false until the first netmap.
* **tsnet:** `Server::loopback`, `Server::local_client`, `Device::loopback` and
  `Device::http_connector` no longer need a netmap, so a program can read the login state from the
  LocalAPI. A connection fails with `Error::NotConnected` until the node has a netmap.
