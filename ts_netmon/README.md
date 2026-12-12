# ts_netmon

The opt-in runtime monitor on Linux and macOS listens for routing and address notifications.
It subscribes before sampling the initial interface state and falls back to polling every ten
seconds if the socket is unavailable. Other platforms report an unsupported watcher to the
supervisor, which logs the failure and continues without automatic recovery.

A settled change to usable addresses or the default interface triggers a rebind only when
the default interface is viable. Minor changes refresh endpoints. An offline transition cancels
deferred work. A long wake can trigger recovery even when the addresses have stayed the same.
The monitor does not track proxy settings or network cost.
