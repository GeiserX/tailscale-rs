* **ssh:** A client that never asks for the method "none" can log in. A password or a public key of any
  value gets the same decision of the policy as "none" does, as in Go. A username that ends in
  `+password` makes the server ask for a password after "none", for clients that cannot handle a login
  without one.
