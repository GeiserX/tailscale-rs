* **ffi:** C programs can run the Tailscale SSH server with `ts_listen_ssh` and stop it with `ts_ssh_close`.
  Both are left out on Windows, which has no login shells to serve.
