* **control:** Connect to an `https` control server over TLS 1.3 offering the
  post-quantum `X25519MLKEM768` key exchange and P-384, as Go does. If that fails or takes
  over 500 ms, the client also tries the previous TLS settings. Set `TS_DISABLE_NOISE_PQ_HTTPS=1` to
  turn it off.
