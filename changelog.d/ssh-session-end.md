* **ssh:** A login shell whose client leaves is hung up and no longer killed, as in Go, so it can clean up,
  and `nohup` works. A session that must end (its access is revoked, its time is up, or its recording
  failed) is hung up first. It is over once its shell has exited, and what
  still runs in its process group is killed after 5 seconds. A `ChannelHandler` can tell the two apart with
  its new method `terminate`. Once a shell has exited, a process that it left behind keeps the session
  open for at most 30 seconds.
* **ssh:** A shell that runs on after its client has left still ends when the policy's `sessionDuration`
  is over, or when its recording fails under a policy that then ends the session. In Go, neither ends
  a shell once its connection has ended. An end that comes while the last output of an exited shell is still
  read now also reaches the processes that the shell left in its process group.
* **ssh:** A login shell starts with no blocked signal and with the default actions of `SIGHUP`, `SIGINT`,
  `SIGQUIT`, `SIGTERM` and `SIGPIPE`, whatever the daemon was started with. Under a daemon that ignored the hangup, for example one started with `nohup`, a
  shell ran on after its client had left.
* **ssh:** `TS_SSH_LOGIN_GRACE_TIME`, `TS_SSH_IDLE_TIMEOUT`, `TS_SSH_DISABLE_PTY`,
  `TS_SSH_IO_DRAIN_TIMEOUT` and `TS_SSH_HUP_ESCALATION` work as in Go.
* **ssh:** An SSH server no longer closes a connection that was quiet for 10 minutes, as in Go. That limit
  was the default `inactivity_timeout` of `russh`, so this value now counts as not set, and any other
  value still counts. For a limit of 10 minutes, set `TS_SSH_IDLE_TIMEOUT=10m`.
* **ssh:** A policy change that takes away a client's access now also ends the shells of channels that
  the client closed before, for as long as its connection is open, as in Go. Such a shell counts as one
  of the 16 sessions of the connection until it has ended.
* **ssh:** A session recorder that speaks HTTP/1.1 and hangs up, or ends its answer, is now noticed at
  once, as in Go. Before, the server noticed it only at the next output of the session.
