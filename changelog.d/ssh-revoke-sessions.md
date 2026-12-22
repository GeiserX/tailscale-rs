* **ssh, security:** A session now ends when the tailnet's SSH policy no longer allows it. The server
  asked the policy at login and for each new session only, so an open session outlived the user's
  access. As in Go, it now asks again on every policy change and when the rule that let the client
  in expires. If the client is denied, or would get another local user, a check or fewer rights,
  each of its sessions gets `Access revoked.` and ends, and the connection closes. An approval that
  expires into a check keeps its open sessions. A logout ends every session. A closed session no
  longer leaves its shell unreaped or its recording open when a background process holds the
  terminal or the recorder stops reading. `TailnetServer` has a new method, `set_close`, with
  a default that does nothing.
