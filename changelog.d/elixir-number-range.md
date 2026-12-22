* **elixir:** A port outside 0..65535 is refused. It was cut to its low 16 bits before, so port 65979
  listened on, connected to or sent to port 443 without an error. Listen, connect, bind and UDP send
  calls, and the `forward_tcp_ports` and `forward_udp_ports` options, now raise `ArgumentError`, as
  they do for a port that is not a number. `listen_tls`, `listen_funnel`, `listen_service` and `whois`
  return the `{:error, reason}` of a wrong argument. An address tuple with a number that does not fit,
  such as `{356, 64, 0, 2}`, is now an invalid address instead of another one.
