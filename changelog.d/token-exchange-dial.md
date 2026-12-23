* **control:** An OAuth or workload identity token exchange now retries a dial that got no answer in
  30 seconds, up to `auth_exchange_attempts`. It waited for the operating system to give
  up and then ended. An attempt with a workload identity still ends after 10 seconds, whatever it
  waits for, and is then retried too.
* **http:** The `connect_tcp` and `connect_tls` functions of `ts_http_util::http1` and
  `ts_http_util::http2` give up on a dial after 30 seconds (`Error::Timeout`) and on a TLS handshake
  after another 10. The dials around the tunnel have no such limit.
