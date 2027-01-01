* **tunnel:** After a long sleep of the system, a node sent its first traffic with keys that the peer had
  already dropped. The traffic stopped for about 15 seconds. Now the node starts a new handshake at once.
  This was so on Linux, Android and Apple systems, where the clock of the node stops during sleep.
  * The state of the session no longer says "established" during that handshake.
  * If the clock of the system is set forward, a new handshake can start early.
