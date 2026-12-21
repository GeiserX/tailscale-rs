* **netstack:** Set `Config::tcp_receive_buffer_size` to reserve a larger TCP receive
  window without increasing send buffers. Each socket allocates the requested size
  up front, capped at 8 MiB. Existing defaults stay at 256 KiB per direction.
  Exhaustive config literals need `tcp_receive_buffer_size: None` to keep the shared size.
