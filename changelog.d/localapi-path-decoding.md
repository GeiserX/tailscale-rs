* **tsnet:** The LocalAPI finds its route also when the request's path is percent-encoded, and
  answers a path with a bad escape with 400, as Go does.
