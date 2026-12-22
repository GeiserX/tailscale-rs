* **control:** `CertIssuer::owns` (default: every domain) lets a renewal loop skip domains its
  issuer cannot issue. Two runtimes that share one `CertCache` now each renew only the domains
  in their own `CertDomains`, with their own keys; before, either loop could renew the other's
  domains and fail.
