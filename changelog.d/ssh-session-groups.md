* **ssh:** A login shell started by a root daemon on macOS now has only the groups of its own user. It
  kept root's groups before. On every platform the groups are now read before the process forks, and
  the shell does not start if a step fails or if the final user or group is wrong.
