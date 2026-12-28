* **ssh:** A peer may have at most 8 SSH connections that have not logged in, and more are closed at once.
  Before, a single peer could keep all other users from logging in. All peers together may have at most
  32, which is half of the 64 connections that a server takes. Connections that have logged in do not
  count. All addresses of a node count as one peer, and so do all sources that are no node. A server
  with its own `TailnetServer` has to keep the sender of `set_login_deadline` until the login. If it
  does not, all connections of a peer count.
* **ssh:** The limit of 4 held checks for each peer also counts all addresses of a node together.
