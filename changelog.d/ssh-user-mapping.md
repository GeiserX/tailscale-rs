* **ssh:** A policy rule for every user but root (`autogroup:nonroot`) no longer lets a client log in as
  the superuser, or as a user that this host does not have. The next rule is tried instead, as in Go.
  `SshPolicy::evaluate`, `evaluate_at_unix` and `evaluate_with_end_at_unix` now take an
  `SshRequestedUser` in place of the username. Set its `may_run_as_itself` only if the name is a local
  account that is not the superuser's. `Device::authorize_ssh` and the SSH servers look this up
  themselves, `serve_ssh_tui` included.
* **ssh:** On a change of the policy, and before each new session, a shell server checks that the local
  account of a client is still the one of the login. If it was deleted, or has another name, user ID or
  primary group ID, the client's sessions end, as in Go. Before, only a rule that maps to `"="` looked
  at the account again. A login shell runs as the account that the login found. If the
  name is no longer that account when the shell starts, or the account database does not answer, the shell
  does not start. Shells that are already running go on. The groups are read at each start of a shell,
  while Go keeps those of the login. So `ssh::ChannelContext` is `#[non_exhaustive]`, and only the server makes one.
* **ssh:** The SSH server waits at most 10 seconds for the local account database. After
  that, a login is refused, and a client that is in keeps the answer of its login. A change of the
  policy, or the end of a rule, no longer waits for the account database at all, and a rule ends at its
  exact time.
