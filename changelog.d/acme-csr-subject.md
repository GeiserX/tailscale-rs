* **control:** ACME certificate requests no longer carry rcgen's default `CommonName`
  (`"rcgen self signed cert"`), which caused Let's Encrypt to reject the finalize step. The subject
  is now left empty so the SAN extension carries the requested domain.
