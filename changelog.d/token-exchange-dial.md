* **control:** An OAuth or workload identity token exchange now retries a dial that got no answer in
  30 seconds, up to `auth_exchange_attempts`. It waited for the operating system to give
  up and then ended.
* **http:** `ts_http_util::http1::connect_tls` gives up on a dial after 30 seconds
  (`Error::Timeout`) and on a TLS handshake after another 10.
