* **portmapper:** Clean-up on a router with `WANIPConnection:2` checks a port again directly before it
  deletes the rule. If the port is not of this node any more, the rule stays and the table is read again. A
  port that cannot be checked does not stop the clean-up of the others,
  and it does not use up their time.
