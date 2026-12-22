* **runtime:** A `CallMeMaybe` is now sent with each round of discovery pings, as in Go, instead of on
  its own 5 second timer. A peer with nothing to ping no longer gets one, a slow direct path gets one
  a minute to look for a better path, and a node that knows no public address of its own still
  sends its local ones. The pings sent after a network change count as a round too. New: `MagicSock::send_pings_and_report`.
* **runtime:** When the direct path to a peer lapses while traffic is flowing, the next packet starts
  path discovery at once instead of waiting for the pinger.
