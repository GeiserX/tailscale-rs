* **elixir:** TCP and UDP `recv` return the payload as a binary, `Tailscale.Tcp.Stream.send` takes one, and the keys of a `Tailscale.Keystate` are binaries, as their types always said.
  They were lists of integers, and sending a binary over TCP raised `ArgumentError`. **Breaking** for code that worked around it: a list is still accepted, but results are binaries now.
