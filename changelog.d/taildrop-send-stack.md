* **taildrop:** `send_file` no longer needs almost all of a 2 MiB thread stack in a debug build. Its
  64 KiB buffer is now on the heap.
