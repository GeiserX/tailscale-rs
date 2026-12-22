* **ssh:** The SSH server closes a connection that has not authenticated within 120 seconds, as Go's does, so a silent peer cannot keep one of the 64 connection slots.
  Each approval step of a check rule moves the deadline to 35 minutes from its start.
  A custom `TailnetServer` opts in by keeping the sender that the new `set_login_deadline` method gives it.
