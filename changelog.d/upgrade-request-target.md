* **http:** The upgrade requests to a control server and to a DERP server name only the path in the
  request line, and put the port in the `Host` header when it is not the default one. Some servers
  and proxies refused the old form.
