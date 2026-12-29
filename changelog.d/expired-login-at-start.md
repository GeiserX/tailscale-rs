* **control:** a node that starts with an expired node key now logs in with a new one, as in Go: with its auth
  key, or at a login URL. It keeps its machine key and its address. Before, it stayed offline with
  `RegistrationError::KeyExpired`. A restart with a valid auth key therefore brings an expired node back.
  `Device::login` now works after a refused first registration. The new error
  `RegistrationError::TailnetLocked` says that Tailnet Lock holds the new key back. See `UPGRADING.md`.
