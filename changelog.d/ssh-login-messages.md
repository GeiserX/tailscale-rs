* **ssh:** A client that is refused now reads why, with the text of Go. russh cannot send a banner once it
  knows the user, so the text goes out by keyboard-interactive, and a client without that method sees no
  reason. The message of an accept action is shown on the standard error of the first session.
  In `SshAccept`, `message` replaces `recording_refusal_message`. It is always the action's own message.
  Read the refusal text of a recording from `on_recording_failure`. A `ChannelHandler` that runs as the
  local user can set `NEEDS_LOCAL_USER`, so a login without that account is refused with a reason.
  `ShellHandler` does.
