* **exit_node:** The exit-node example now saves node-key changes accepted by control to `keys.json`,
  so restarting uses the new key. Use a dedicated, writable local `--state-dir`. The runner holds
  `keys.lock` there and refuses linked identity files or a second runner using the same directory.
  On Unix, remove group and other write permission from the directory before starting.
