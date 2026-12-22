* **runtime:** A peer whose direct path stops being trusted no longer loses packets while the
  path is checked again. Each packet goes over DERP and to the peer's last direct address,
  as Go does, until the path is trusted again or the address is cleared.
