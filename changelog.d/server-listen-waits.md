* **tsnet:** `Server::listen_tls`, `Server::listen_funnel` and `Server::listen_service` wait until the
  node is up, as Go's do. `listen_tls` can again be the first call after the start: it no longer
  refuses the certificate because the network map has not come yet. While a person has to log in or
  control cannot be reached, the calls go on waiting. They end with an error when control refuses the
  login for good or the device stops. `listen_funnel` then reports the reason as
  `ListenFunnelError::Start`, not as a missing Funnel permission.
* **tsnet:** `Server::up` returns once the first network map has come, so its status has the node's
  addresses, as Go's does.
* **runtime:** *breaking:* before the first network map, `Device::get_certificate`,
  `Device::cert_pair`, `Device::listen_tls` and a `Device::set_serve_config` with an HTTPS port fail
  at once, as Go's `LocalClient` does, instead of waiting for the registration. `Server::cert_pair`
  is the same. Call `Device::self_node`, which waits for the network map, or `Server::up` first.
* **control:** *breaking:* the reason of that refusal is the new `CertError::NoNetmap`, "the node is
  not up yet". The enum is exhaustive, so a caller that matches every variant needs a new arm.
