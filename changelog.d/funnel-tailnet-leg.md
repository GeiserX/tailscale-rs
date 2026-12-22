* **funnel:** `Device::listen_funnel` without `funnel_only` now also listens on the tailnet, as Go
  `ListenFunnel` does. Tailnet connections arrive TLS-terminated over the same receiver, with
  `target` set to the local overlay address and `src` to the peer. Set `funnel_only` to keep the
  old public-only behaviour. A port already held by another listener now fails with the new
  `FunnelError::Listen` variant; add an arm for it if you match `FunnelError` exhaustively.
