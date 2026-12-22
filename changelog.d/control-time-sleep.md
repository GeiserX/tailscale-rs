* **control:** Take the clock offset to control from the time a response arrives, not from after a
  pause that the response asks for. The offset could be wrong by up to five minutes, so expired
  peers stayed usable for that long.
