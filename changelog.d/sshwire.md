* Tailscale SSH now follows check rules over Noise, shows approval instructions to keyboard-interactive clients and refuses malformed policy actions.
  `ChannelServer` refuses nonzero session duration limits until it can enforce them. Omitted and zero durations remain unlimited.
