* **ssh,control:** An SSH server running on port 22 (`serve_ssh`, `listen_ssh`, `serve_ssh_tui`) now advertises its public host keys to control (`HostInfo.sshHostKeys`) and withdraws them when it stops, so a peer's `tailscale ssh` can check them.
  `/debug/prefs` reports `RunSSH` as true while such a server runs.
  Servers on other ports work as before and are not advertised.
  Added `SshServers` and `Runtime::ssh_servers`.
  **Breaking:** `ts_control::Config` has the new public field `ssh_servers`. A literal that lists every field must add `ssh_servers: Default::default()`, and a pattern that lists every field must add it or `..`.
