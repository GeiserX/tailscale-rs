* **control:** `CertIssuer::owns` (default: every domain) lets a renewal loop skip domains its
  issuer cannot issue. Two runtimes that share one `CertCache` now each renew only the domains
  in their own `CertDomains`, with their own keys; before, either loop could renew the other's
  domains and fail. A registration or a due handshake now wakes every loop on the cache, so the
  owning loop never misses the wake, and a wildcard belongs to a node only while control grants
  it `dns-subdomain-resolve`.
  `CertCache::get_or_issue` now refuses a name its issuer does not own with the new
  `CertError::NotCertDomain`, before it reads the cache, and both it and a background renewal
  check ownership again right after waiting for the domain lock, so a capability control
  revokes during the wait stops the issuance.
* **control:** BREAKING: `CertError` has a new variant, `CertError::NotCertDomain(String)`, and
  the enum is exhaustive. A caller that matches every `CertError` variant needs a new arm, for
  example `CertError::NotCertDomain(name) => ...`, or a wildcard arm.
