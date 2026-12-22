* **tsnet:** `TSNET_FORCE_LOGIN=1` now makes a `tsnet::Server` that starts on a stored identity
  log in again with a new node key, with its auth key if it has one. `Server::up` waits for that
  login. A value that is not a Go boolean fails the start with the new `Error::InvalidEnv`.
* **tsnet:** `FunnelOptions::tls` is now used instead of ignored: your acceptor terminates the
  Funnel connections, and the tailnet ones too without `funnel_only`. The node's own certificate
  is not requested. With a TUN device the listener serves the Funnel connections only. Outside the
  facade, call the new `Device::listen_funnel_with_tls`.
