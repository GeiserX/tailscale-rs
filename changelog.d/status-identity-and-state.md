* **status:** The LocalAPI `/localapi/v0/status` body is now Go's `ipnstate.Status` JSON, so Go
  tooling can read it. **The format changed:** `self` is `Self`, the `peers` list is a `Peer` map
  keyed by node key, field names are Go's, and times are RFC 3339 instead of Unix seconds. What the
  node does not know (byte counts, handshake times, endpoint candidates) has Go's zero value, and
  `CapMap` has names without values.
* **status:** `Status` now has the node's `state` (with `DeviceState::auth_url()`), `backend_state`
  (Go's name for it), `tun`, `cert_domains` and `users`, and `TailnetStatus` has `name` and
  `magic_dns_enabled`. `StatusNode` has the numeric id, node key, host name, OS, owner, sharer,
  tags, creation and key-expiry times, capability names, PeerAPI URLs and the sharee and
  exit-node flags.
  Code that builds these structs by hand must set the new fields; `Status` and `TailnetStatus`
  now have a `Default` for that. `Location::from_hostinfo` is gone: read `Node::extra.host`.
* **status:** `Device::status` no longer blocks while the first registration waits for a person
  or an admin. It answers with the state, and so the URL to visit, and no nodes.
* **control:** A node whose `Location` has an escaped character, such as `&`, is no longer refused.
