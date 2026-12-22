* **runtime:** *breaking:* the node answers while its first registration is in progress. Before,
  every call that asks the control runner waited until control had authorized the node, possibly for
  ever. `Device::watch_ipn_bus` now shows the state and the login URL at once. `set_hostname`, the
  advertised routes and the other setters are stored and go into the next register request. Reads
  such as the DNS configuration, the netcheck report, the certificate domains, the Tailnet Lock log
  and the file targets answer with what is known.
* **runtime:** *breaking:* `Device::status` answers at once in every state. Before the first netmap
  it has no self node and no peers, except those of a cached netmap that the node started from.
* **runtime:** *breaking:* `Device::ipv4_addr`, `Device::ipv6_addr` and `Device::self_node` fail with
  the new `Error::NotConnected` when no netmap can come: the node needs a login or an approval, or
  its registration keeps failing. They still wait while the node comes up.
* **runtime:** *breaking:* when control refuses the registration for good, `whois`, `peer_by_name`,
  `peer_by_tailnet_ip`, `peers_with_route`, `direct_path` and a dial by name end with
  `Error::NotConnected` instead of waiting for a first netmap. The new
  `ts_runtime::ErrorKind::RegistrationRefused` names that reason. A node that started from a cached
  netmap still answers from it.
* **runtime:** the reason of such a refusal stays in `DeviceState::Failed` through later network and
  HTTP errors, until control gives another answer, a logout or a new login. The retries go on.
* **runtime:** a failed follow-up request no longer hides the login URL behind
  `DeviceState::Failed`.
* **runtime:** a logout during the first registration ends it. The state is `DeviceState::Failed` with
  the new, permanent `RegistrationError::LoggedOut`, and every call that waited for the registration
  returns, `Device::wait_until_running` without a limit included.
* **runtime:** *breaking:* the hidden `ControlRunnerError::LoggedOut` is gone. The control runner no
  longer stops at such a logout.
* **control:** the first registration tells an expired key and a demand for a new signature from
  success. This includes a key that expires while a person logs in: the old login URL goes away. The
  node reports `RegistrationError::KeyExpired` or `RegistrationError::AuthRejected` and
  does not come up on a key that control refuses.
* **control:** a login URL that control has used up is withdrawn at once, with the new
  `AuthKind::UrlGone`. Before, the URL stayed on show while the node could not register again.
* **control:** the login URL is no longer in any log line or error text, `DeviceState::NeedsLogin` and
  `Error::MachineNotAuthorized` included. The typed URL is still there for a user interface. A login
  URL or an auth key that control quotes in an answer is removed from the message, and logs leave
  out control's own text. The user name and password of a control URL are not logged either.
* **control:** the first retry of a registration comes after about 10 milliseconds, as in Go, and the
  waits grow to between 15 and 45 seconds.
* **control:** `AsyncControlClient::check_auth` and `start_registered` report an expired key and a
  demand for a new signature as errors too.
