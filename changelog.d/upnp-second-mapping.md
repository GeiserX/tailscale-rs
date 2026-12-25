* **portmapper:** On a router with `WANIPConnection:2`, clean-up after a lost answer stopped at the
  first rule that it deleted. A second rule of this node at a port that the router chose stayed there,
  without an end if the lease was permanent. Clean-up now reads the whole table and deletes each rule
  that is exactly of this node.
