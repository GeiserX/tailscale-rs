# ts_netmon

The runtime monitor on Linux, macOS and Windows listens for routing and address notifications.
It is opt-in, except in TUN mode on Windows, where it always runs. CI runs the tests of the
Windows part on Windows, but TUN mode as a whole has not run on a Windows host yet. The monitor subscribes before sampling the initial interface state and falls back to
polling every ten seconds if the notifications are unavailable. Other platforms report an unsupported watcher to the
supervisor, which logs the failure and continues without automatic recovery.

A settled change to usable addresses or the default interface triggers a rebind only when
the default interface is viable. Minor changes refresh endpoints. An offline transition cancels
deferred work. A long wake can trigger recovery even when the addresses have stayed the same.
The monitor does not track proxy settings or network cost.
