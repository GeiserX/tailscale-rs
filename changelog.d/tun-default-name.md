* **runtime:** A TUN node with no interface name now takes the platform's default, as `tailscaled`
  does: `tailscale0` on Linux, `Tailscale` on Windows and the next free `utunN` on macOS. Before,
  the default was `tailscale0` everywhere, which macOS refuses, so a macOS TUN node without a name
  did not start. A bare `utun` in `TunConfig::name` also asks macOS for the next free number.
