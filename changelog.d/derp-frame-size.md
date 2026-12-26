* **derp:** A relayed packet close to 64 KiB no longer drops the DERP connection. Outgoing packets
  over 64 KiB are logged and skipped on the transport send path instead of ending the session.
