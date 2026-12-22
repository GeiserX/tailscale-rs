* **runtime:** A peer whose peer-relay path stops being trusted no longer loses packets while the
  path is checked again. Each packet goes over DERP and to the last relay address, as Go does,
  until a path is trusted again or the address is cleared.
