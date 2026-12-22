* **dataplane:** A decrypted packet reaches the TUN device or the netstack at the length its IP
  header states. Before, up to 15 bytes of the sender's padding came with it.
