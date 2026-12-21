* **tsnet:** A persistent `tsnet::Server` with neither `dir` nor `store` now keeps its identity
  under Go's default directory, `UserConfigDir/tsnet-<program>` (for example
  `~/.config/tsnet-myapp` on Linux), instead of registering a new node on every run. Ephemeral
  servers keep a fresh in-memory identity. To keep the old behaviour, set `ephemeral = true` or
  pass `store = Some(Arc::new(MemStore::default()))`.
