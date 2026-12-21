* **runtime:** An expired node with a retained auth key now starts one automatic login
  after withdrawal. Removal never triggers it. Unlocking an expired node no longer
  needs another map. Set `reauth_on_expiry` to `false` to opt out.
