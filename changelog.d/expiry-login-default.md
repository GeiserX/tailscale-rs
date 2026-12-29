* **config:** `Config::reauth_on_expiry` is now `false` by default, as in Go. A node with an auth key stays
  offline when its node key expires, until the program logs in. Before, it logged in by itself, also after
  an admin had expired the key. Set the option to `true` to keep that. C, Python and Elixir have the
  option now too. See `UPGRADING.md`.
