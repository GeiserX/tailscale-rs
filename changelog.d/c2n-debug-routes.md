* **control,runtime:** Serve the c2n `/debug/prefs`, `/debug/component-logging`, `/debug/netmap`,
  and `/debug/health` routes through a new `ts_control::C2nState` trait installed on
  `Config::c2n_state` by `ts_runtime::Runtime::spawn`, matching Go v1.106.0 response shapes with
  private keys and `log-upload-auth` redacted.
  `/debug/component-logging` answers with an error for every component, because the embedder owns
  the log filter.
