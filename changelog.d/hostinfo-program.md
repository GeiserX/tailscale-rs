* **control:** `Config::program` says what the program is that runs the node: how it is packaged and
  whether it can update itself. The default is a program that embeds the library, as before.
  With `auto_update_apply`, a node now tells control that it allows updates only if
  `ProgramInfo::can_update` is set too, because the library has no updater. A node with a TUN device no
  longer calls itself a userspace node.
