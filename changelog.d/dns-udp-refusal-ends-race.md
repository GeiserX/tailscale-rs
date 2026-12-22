* **runtime:** A DNS server that answers `SERVFAIL` or `REFUSED` over UDP no longer holds up the
  query. MagicDNS takes that answer as the server's result and asks the next server at once.
  Before, it also asked the same server over TCP and waited for the result.
