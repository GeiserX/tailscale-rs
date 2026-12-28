* **acme:** A wildcard certificate (`*.host.tailnet.ts.net`, which needs the `dns-subdomain-resolve`
  capability) could not be issued, because its challenge record was published under a name that the CA
  does not look at. The certificate now also covers the name without `*.`, as in Go.
