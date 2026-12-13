* **serve:** A WebSocket or other upgrade request through a Serve proxy now ends when the client
  closes, even after the client sent bytes early, so a silent backend no longer holds the port's
  connection slot. A client that sends more than 64 KiB before the backend answers is disconnected.
