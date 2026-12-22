* **runtime:** A packet filter, DNS or router failure that comes back after a recovery now reports
  its own start time in `UnhealthyState::broken_since`, also when nothing read the health state in
  between. The same goes for `not-in-map-poll` when the client reconnected and lost control again.
