* **control:** With the opt-in network monitor on, the control client now stops while the host has no
  usable network. When the monitor reports the link offline, the client drops its map poll, any
  registration or non-streaming update in flight and any reconnect wait, and starts no new map poll,
  registration or update until the link returns, instead of retrying against a down link on a
  growing backoff. A login goal is kept, and the poll restarts at once when the link is back. Logout
  still runs. A node that boots with no network still fails to start, and a link change during
  start-up is not applied. `ControlHandle::set_paused` and `ControlHandle::link_paused` are new.
