* **ssh:** A policy rule for every user but root (`autogroup:nonroot`) no longer lets a client log in as
  the superuser, or as a user that this host does not have. The next rule is tried instead, as in Go.
  `SshPolicy::evaluate`, `evaluate_at_unix` and `evaluate_with_end_at_unix` now take an
  `SshRequestedUser` in place of the username. Set its `may_run_as_itself` only if the name is a local
  account that is not the superuser's. `Device::authorize_ssh` and the SSH servers look this up
  themselves, `serve_ssh_tui` included.
