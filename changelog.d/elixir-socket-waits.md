* **elixir:** A process that waits in `Tailscale.Tcp.Listener.accept`, `Tailscale.Tcp.Stream.recv`,
  `Tailscale.Udp.recv`, `Tailscale.Funnel.Listener.accept` or `Tailscale.Funnel.Stream.recv` holds no
  thread of the VM. Ten waiting processes used to stop the VM, file access included. A process that
  is killed while it waits loses no data, datagram or connection: the next call gets it. The five
  functions take an optional timeout in milliseconds and then return `{:error, :timeout}`. Without
  one they wait without a limit, as before.
* **elixir:** A socket or stream keeps its device running, as a listener does.
