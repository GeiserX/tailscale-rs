* **ssh:** A login shell whose client leaves is hung up and no longer killed, as in Go, so it can clean up,
  and `nohup` works. A session that must end (its access is revoked, its time is up, or its recording
  failed) is hung up first. It is over once its shell has exited, and what
  still runs in its process group is killed after 5 seconds. A `ChannelHandler` can tell the two apart with
  its new method `terminate`. Once a shell has exited, a process that it left behind keeps the session
  open for at most 30 seconds.
* **ssh:** A login shell starts with the default signal actions and no blocked signal, whatever the daemon
  was started with. Under a daemon that ignored the hangup, for example one started with `nohup`, a
  shell ran on after its client had left.
* **ssh:** `TS_SSH_LOGIN_GRACE_TIME`, `TS_SSH_IDLE_TIMEOUT`, `TS_SSH_DISABLE_PTY`,
  `TS_SSH_IO_DRAIN_TIMEOUT` and `TS_SSH_HUP_ESCALATION` work as in Go. With no `TS_SSH_IDLE_TIMEOUT`,
  the `inactivity_timeout` of the server's config still counts, which is 10 minutes by default. Go has
  no limit then.
