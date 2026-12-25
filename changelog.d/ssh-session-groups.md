* **ssh:** A login shell started by a root daemon on macOS now has only the groups of its own user. It
  kept root's groups before. On every platform the groups are now read before the process forks, and
  the shell does not start if a step fails or if the final user or group is wrong.
* **ssh:** A login shell enters its user's home with the rights of that user. Before, the daemon entered
  it as root, so a shell could start in a directory that only root may enter. A home that is missing or
  closed to the user no longer keeps the shell from starting: it starts in `/`, as in Go.
* **ssh:** Before a shell starts, the daemon also checks that the real user and group are the session's
  and that the old ones cannot be taken back, as in Go.
