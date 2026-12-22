* **runtime:** A node asks the STUN servers for its public address again when the DERP map changes.
  Before, new STUN servers were first used by the next periodic request, up to 26 seconds later.
