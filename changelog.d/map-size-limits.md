* **control:** A node takes a network map of up to 256 MiB on the wire and 1 GiB decompressed, the limits
  of Go. Before, the limits were 16 MiB and 64 MiB, and a node in a very large tailnet got no map.
