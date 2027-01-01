* **dial:** The futures of `Device::dial`, `dial_tcp` and `dial_udp` are `Send`, so a program can use them
  inside `tokio::spawn`. Before, such a program did not compile.
* **dial:** `Device::resolve_dial` gives the address that `Device::dial` would connect to, without a connect.
