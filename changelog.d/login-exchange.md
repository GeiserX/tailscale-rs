* **control:** A submitted login now keeps its new node key separate until control returns an answer
  without an error, signature request, expiry or auth URL. Even an authorized machine can have a
  pending URL. A pending URL retains the trial key, a rejection discards it, and an approval wait
  without a URL commits it. On `NodeKeyExpired` the client can generate one new key per login.
  A further expiry fails with `InternalErrorKind::NodeKeyExpired` and retries with backoff.
