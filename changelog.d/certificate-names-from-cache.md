* **tls:** After a restart, the certificate names of the network map that the node restores from
  `Config::netmap_cache_dir` count before control answers, as in Go. Before, `Device::listen_tls`,
  `Device::get_certificate` and `Device::cert_pair` failed with `CertError::NoNetmap` until control sent
  the first map. A map of another node key, or of an expired one, does not count. Until control answers,
  only a certificate that is stored in `Config::cert_dir` is given out. Without one the error is still
  `NoNetmap`, and no order starts. A renewal that is due starts with the first map of control.
  `Device::cert_domains` stays empty until then.
