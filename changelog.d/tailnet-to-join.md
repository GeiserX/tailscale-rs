* **control:** `Config::tailnet` names the tailnet that the node should join, as in Go's `ipn.Prefs`.
  With `required:` in front, the control server refuses a login to another tailnet.
  `tsnet::Server::tailnet` takes the ID of the tailnet, and `Server::up` returns an error if the node is
  in another one.
