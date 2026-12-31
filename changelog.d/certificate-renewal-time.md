* **tls:** A node now asks the CA when to renew a certificate (ACME Renewal Information, RFC 9773). It
  renews at a random time in the window that the CA names, so it also replaces a certificate that the CA
  must revoke. Without an answer, it renews after two thirds of the lifetime, as before. The order names
  the old certificate, so Let's Encrypt does not count it for its rate limits.
  Go asks once per certificate and process. This node asks again when the CA says so, one hour to one day
  later. The CA can also want a renewal before two thirds of the lifetime. Then, unlike Go, the node waits
  until the certificate is 24 hours old, or a tenth of its lifetime if that is shorter. Without this limit,
  a faulty CA could make a node order without end. If the window ends with the certificate, the node
  renews the same time before that end, so that it can try again after an error.
* **tls:** `CertIssuer` has two new methods with defaults, `renew` and `renewal_info`. An issuer of your
  own works as before.
* **tls:** A caller can stop waiting while its new certificate is written. The next caller now waits for
  that write and orders nothing. A stored certificate no longer ends a rate limit of the CA.
