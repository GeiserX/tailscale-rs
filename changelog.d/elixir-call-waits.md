* **elixir:** The other calls that can wait for long hold no thread of the VM either: `send` on a TCP
  or a Funnel stream while the other side does not read, `Tailscale.Funnel.Stream.close` behind such a
  `send`, a Taildrop send, `get_certificate`, `listen_tls`, and every address, peer, connect, bind and
  listen call that waits for the first network map. Ten of them at once used to stop the VM, file
  access included. When a process is killed in such a call, the call now ends with it: a Taildrop
  transfer stops, and a stream has at most the start of the message, once. An empty `send` on a TCP
  stream returns `{:ok, 0}` instead of waiting forever.
