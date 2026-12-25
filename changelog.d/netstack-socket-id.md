* **netstack:** Data or a close that was meant for a connection that had already ended could reach an
  unrelated connection of the same node. This is fixed. `ts_netstack_smoltcp_core` now identifies a socket
  by the new type `SocketId`, not by smoltcp's `SocketHandle`. Change the type where you store the handle of
  a response or send it with a command. `TcpStream` and the other socket types work as before.
