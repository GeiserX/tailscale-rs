* **device:** new `Device::stop` and `Device::stopped`, which work on a shared `&Device`. `stop` ends
  the node also while other callers hold it: it drops a registration in progress and every request to
  control, gives waiting calls an error, and frees the state directory for a new device. `stopped`
  waits for the end with a limit. When it returns `true`, the sockets are closed too, so a new device
  can bind the same ports.
* **device:** a peer lookup before the first netmap is refused while 1024 others wait, and a request
  to control ends when its caller stops waiting for it.
