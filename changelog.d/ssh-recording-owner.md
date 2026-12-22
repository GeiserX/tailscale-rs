* **ssh:** A session recording now names the login of the owner of the node the session came from
  (`srcNodeUser`), as Go's does. A tagged node still records its tags instead.
  **Breaking:** `ssh::ChannelContext` has the new public field `src_login`, the login name of the
  peer's owner. Code that builds one must set it, and a pattern that lists every field must add it
  or `..`.
