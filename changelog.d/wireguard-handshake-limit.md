* **tunnel:** A handshake initiation counts as load only if its `mac1` is valid. A node asks for cookies when
  many such initiations wait at the same time, or when they take up much of its time. Otherwise a peer
  connects at its first try.
