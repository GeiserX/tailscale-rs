* **control:** The control-to-node routes match the percent-decoded path, as Go's do, so a request
  for `/%65cho` reaches `/echo`. A request whose path has a bad escape gets no answer. The LocalAPI
  proxy passes on a target whose path is still escaped.
