* **windows:** Only the user of the program and Administrators can open the key file and the netmap cache.
  Before, both took their rights from their folder, so in a shared folder other accounts could read the
  node's private keys, or change the cached netmap. Another account without administrator rights can no
  longer use a shared key file. See `UPGRADING.md`.
