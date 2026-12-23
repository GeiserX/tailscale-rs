* **runtime:** *breaking:* an HTTP error from control during registration, such as a 500, is no
  longer reported as `RegistrationError::AuthRejected`. It is the new `RegistrationError::Control`,
  which carries the status and is not permanent. `AuthRejected` now means that control or the node
  judged the credentials. A rate limit (HTTP 429, or 503 with `Retry-After`) is not reported as an
  error: the node waits as long as control asks, as before.
* **control:** `InternalErrorKind::HttpStatus` carries the status of a failed registration. Before,
  it was `InternalErrorKind::Http`.
* **control:** the status of a failed registration is reported at once. Before, the node first read
  the body, and a body that never ended turned an HTTP 500 into an unreachable control. A rate limit still
  reads its body, for at most two seconds.
* **control:** *breaking:* a control server URL that is not `http` or `https` fails `Config::validate`,
  and so `Device::new`, with the new `ConfigError::ControlUrlUnsupported`. Before, the device started
  and reported an error that looked temporary, after its control runner had stopped.
