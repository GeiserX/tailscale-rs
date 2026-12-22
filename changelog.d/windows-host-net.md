* **host_net:** TUN mode now sets up host networking on Windows, where it stopped at start before. It
  programs the interface addresses, the routes and DNS (Name Resolution Policy Table rules and the
  search domains), as Go does, and `clean_up_dns` removes the rules an earlier process left. For now
  a TUN node on Windows refuses an exit node and accepted subnet routes, at start and in
  `set_exit_node` and `set_accept_routes`. Run one node per Windows machine. The backend has not run
  on a Windows host yet.
