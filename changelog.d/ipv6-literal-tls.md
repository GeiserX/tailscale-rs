* **control, derp:** a control server or a DERP server with an IPv6 address in its URL, such as
  `https://[2001:db8::1]`, is reached over TLS. Before, the connection failed before the handshake,
  because the brackets of the URL went into the TLS server name.
