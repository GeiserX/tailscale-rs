# Changelog

Record breaking or significant changes here. All dates are UTC.

## Unreleased

### ⚠ BREAKING CHANGES

* **runtime:** A map-poll 404 now publishes `DeviceState::NodeRemoved`. A caller waiting in that state gets `RegistrationError::NodeRemoved` immediately. This is recoverable and the runner continues polling. The public `RegistrationError` enum is now non-exhaustive. Add a wildcard arm to downstream matches and use `is_permanent()` to decide whether to retry (#797).

* **runtime, control:** `ts_control::Persist` carries the private node key (`private: Arc<ts_keys::NodeKeyPair>`, as Go's `Persist.PrivateNodeKey`) and is no longer `Copy`.
  * Every `StatusReceiver` consumer now sees the private key. `Debug` redacts it, and equality compares the public keys.
  * `Persist::node_key` is now a method that reads the public half of the key pair, so the two cannot disagree; `Persist::private()` returns the pair. Code that read the `node_key` field calls the method.
  * `Persist::new` is public and takes the key pair.
  * New: `ts_magicsock::MagicSock::set_node_key` and `node_key`.
* **runtime:** the peer tracker installs peers only through `NodeBackend`, from the control runner's ordered maps. The runner publishes each map as an `Install` (the folded map, its session open, the epoch and the cache acknowledgement) beside the legacy update, and a logout as `Reset`; the tracker's `Message<Arc<StateUpdate>>` handler, which installed from the update's peer fields, and `EpochStarted` are gone, and so are its delta, patch and liveness appliers and the second copy of the whole-set admission. A map that only patches peers it holds is applied in place by `NodeBackend::update_delta` (as Go's `UpdateNetmapDelta`), with the gates that kept it equal to a whole admission; every other map is admitted whole. **Behaviour changes.** (1) While the Tailnet Lock authority is unchanged, the expiry timer re-judges only the installed peers, as Go's `handleNetmapExpiry` reinstalls `netMapWithPeers` (`local.go:2255-2270`, `nb.go:646-660`). This runtime still runs the same pass immediately when control's clock changes, where Go only records the sample (`expiry.go:56-74`). If either pass sees a new authority, it re-evaluates the whole retained map, including peers the lock filtered. (2) A local clock that steps back no longer restores a peer the pass had expired: it stays expired until the next map or a Tailnet Lock authority change judges the map again. (3) A logout withdraws every installed peer (it used to keep them) and no pass judges the old map once the epoch has moved; a map of the old epoch that is still queued is dropped. (4) A cached netmap whose peer list repeats a node ID is not replayed: its peers are withheld until control's first map, as for a cache the lock does not vouch for, where the old replay judged each of the repeated ID's rows, so which one survived depended on their order. A cached netmap with peers and no self node is withheld the same way, as the tracker cannot install it. **API note (breaking):** `Runtime::peer_tracker` is public and its `Message<Arc<StateUpdate>>` handler is removed: external callers can no longer install peers through the tracker (`Install` and `Reset` are crate-private): the control runner owns installation, and the public tracker handle remains for lookups. `ts_runtime::peer_tracker::EpochStarted` is removed.

### Features

* **dataplane, runtime:** copy a retried hybrid handshake to the peer's DERP transport when the peer is routed over a direct path and has a DERP route, as Go does since tailscale `ee54083f3`: a direct path whose PMTU drops the 1348-byte initiation while disco pings still pass no longer keeps the handshake from completing, as long as the DERP route is usable. The retried initiation (the retransmit timer's) and the hybrid response that echoes its retry bit go out both ways; first handshakes, cookie replies and transport data do not. Nothing is mirrored while every peer is classic, which is all of them until we declare capability version 152. **API note:** `ts_tunnel::is_retry` (wireguard-go `PacketIsRetry`) and `ts_dataplane::DataPlane::derp_routes` are new public items; `DataPlane` already had a private field, so no struct literal breaks.
* **tka:** add `ts_tka::resign_nks`, a port of Go's `tka.ResignNKS`: it wraps a node-key signature in a rotation signature for a new node key, signed by the node's own tailnet-lock key, returns the old signature unchanged when it already names the new key as its pubkey, and trims a chain past 15 keys as Go's `maybeTrimRotationSignatureChain` does. Only `ts_control`'s register helper `resign` calls it, and nothing calls that yet; register will use it when control asks a node to re-sign. On the Go-generated cases in `ts_tka/tests/data/tka_resign_nks_golden.json` its output matches Go's byte for byte. As in Go, the trim counts only signatures that name a node key, so a chain of 15 keys that also holds a signature naming none (a credential at the bottom, or a rotation with an empty pubkey) is not trimmed, and its re-signed form is too deep for either decoder to accept.
* **control:** the register path can send a re-signed node-key signature as Go's `doLogin` does: `RegisterRequest.NodeKeySignature` in Go's `[]byte` form (padded standard base64), made by `ts_tka::resign_nks` with the node's tailnet-lock key for its node key, only when the node has an old node key and control sent a signature to re-sign (a failure is logged and the register goes out unsigned, as in Go). Nothing sends one yet: every register leaves the field out, as before, and the register response's `NodeKeySignature` is still not read. Answering control's request to re-sign (rotate the node key, re-sign, register again) is not built yet; the engine can now take a rotated key (see the runtime entry below). Go-generated wire fixture: `ts_control/testdata/register_resign.json`. `ts_control`'s `async_tokio` feature now depends on `ts_tka`. **API note:** `ts_control_serde::RegisterRequest::node_key_signature` was the base64 text (`Option<&str>`) and now holds the signature bytes (`&[u8]`, empty for none), written through the same Go `[]byte` serde as `Node::key_signature`.
* **tunnel:** speak Tailscale's hybrid post-quantum WireGuard handshake (X25519 + ML-KEM-768, 1348/1196-byte messages, byte-compatible with wireguard-go) per peer through `PeerConfig::hybrid`. It is off by default and every tailnet peer stays classic until we declare capability version 152. A hybrid message with a reserved type-word bit set, other than the retry bit, is dropped, as wireguard-go drops any handshake message with one; classic messages here still accept them. The raw ML-KEM shared secret is wiped after use. **API note:** `PeerConfig::hybrid` is a new public field, so code that builds `PeerConfig` with a struct literal must set it (`false` keeps the classic handshake).
* **tunnel:** add `Endpoint::set_private_key`, a port of wireguard-go's `Device.SetPrivateKey`, for node-key rotation. Like Go's, it takes the private key alone and derives the public half, so the peer it removes and the `mac1` state always match the key that handshakes. The same private key (compared in constant time) changes nothing. Otherwise the call removes the peer that holds the new public key, swaps the key with its `mac1` and cookie state, and, as Go's `ExpireCurrentKeypairs` does, takes each initiation in flight out and makes `current` and `next` unable to send while they still receive. A confirmation that promotes such a `next` delivers its data but reports no new session in `sessions_established`, as Go's `SendPriorityMessage` sends nothing on a keypair that cannot send. As in Go, the retired initiation's retransmit timer stays armed and sends a retry under the new key at its deadline, with the attempt count carried on. The retired initiations come back in `KeyChanged`, so the caller can wipe them after releasing its lock. A pending initiation is now boxed, which shrinks `Peer` from 616 to 384 bytes.
* **tunnel:** a reactive keepalive (the one owed after received data) that finds no keypair able to send now stages an empty packet and starts a handshake, as Go's `SendKeepalive` does. Before, it was skipped. After a key change, a peer that sends us data on the old keypair therefore gets a handshake under the new key even when we have nothing to send. The persistent keepalive keeps its rule: with no keypair able to send it sends nothing, starts no handshake and lapses, so an idle tunnel does not rekey on its own (wireguard-go's would start a handshake, and its completion arms the keepalive again). An idle peer handshakes at its next packet, after a key change too.
* **control:** honour control's rate limits on register, the map poll and map updates, as Go does since capability versions 137 and 147: a `429`, or a `503` with a non-empty `Retry-After`, makes the client wait the delay control asked for (capped at five minutes; an unparseable, non-positive or over-an-hour value, or a `429` without one, becomes a random 5-10 s) instead of its own backoff. A `503` without `Retry-After` stays a plain HTTP failure. A rate-limited map poll reconnects after that delay, and a rate-limited Hostinfo or side update no longer ends the poll: it is retried after the delay with the state as it is then, and a reconnect does not cut that delay short. A runtime shutdown ends a start-up wait. `ts_control::Error::RateLimited` now carries a `RateLimitError` with the delay and control's trimmed message; its `Display` shows the message escaped and cut to 256 characters. A reauth ends the wait before a reconnect at once. **API note:** `ts_control::Error::RateLimited` held a `Duration` and now holds a `RateLimitError` (read `.retry_after`, or `.wait()` for the capped delay).
* **control:** carry the self node's `StableTailnetID` (capability version 148) into `Status::current_tailnet.stable_id`, as Go's `Status.CurrentTailnet.StableID`, and into the tsnet LocalAPI `/status` JSON (`current_tailnet.stable_id`), the C FFI (`ts_current_tailnet_stable_id`), Python (`status()["current_tailnet"]`) and Elixir (`Tailscale.Status.current_tailnet`). Control only sends it on the self node, and only the self node's is read. The declared version stays 125, so a control server that sends the id only to clients declaring 148 or later leaves it empty for now. **API note:** `ts_control::Node::stable_tailnet_id` (also `tailscale::NodeInfo`) and `tailscale::Status::current_tailnet` are new public fields, so code that builds either with a struct literal must set them (`None`).
* **control:** add `PeerChange::apply_to`, which holds the peer-patch field rules the peer tracker uses. Inside the crate, a netmap aggregate now folds map-poll frames into the netmap they leave behind, with Go's map-session rules (capability versions 135 and 149), which the netmap cache now stores.
* **control:** answer the c2n debug paths `/debug/netmap`, `/debug/health`, `/debug/tka/log` and `/debug/rejects` (capability versions 127, 128, 138 and 146) with Go's exact `400 unknown c2n path` bytes (`Connection: close`, `Content-Type: text/plain; charset=utf-8`, `X-Content-Type-Options: nosniff`, trailing newline). That is the answer of Go's `tsnet`, which does not link `feature/tailnetlock` or `feature/connreject`, and of Go's `ts_omit_debug` build, and both declare 152. The responder's other refusals (`405 bad method`, and the remote-config `403` and `400`) carry the same Go framing. The declared version stays 125.
* **control:** add `Hostinfo.RemoteConfig` (capability version 142). `ts_control::Config::advertises_remote_config` sends it on every register, map request and logout while `Config::remote_config` is on and the installed LocalAPI declares the new `LocalApi::supports_remote_config` (default `false`: it must serve Go's prefs routes with a live opt-out and answer without waiting on the map poll). No LocalAPI in this tree declares it, so, like Go's `tsnet`, the node does not advertise the field. `HostInfo` has the new `remote_config` field (a `null` reads as `false`) and encodes its fields in Go's order (`ServicesHash` now precedes `PeerRelay`). The declared version stays 125. **API note:** `ts_control_serde::HostInfo` has a new public field, `remote_config`, so code that builds it with a struct literal must set it (`false`).

### Bug Fixes

* **runtime, magicsock:** a peer reachable only through a confirmed peer relay is now routed over it instead of DERP, as Go does (`endpoint.addrForSendLocked`). The route updater promotes a peer to the magicsock transport on `MagicSock::has_send_path` (trusted direct address, else trusted confirmed relay path) rather than on the direct address alone. A peer that left the netmap now also has its relay path and relay attribution retired (unless another live peer still uses its disco key), so one readmitted under the same disco key needs a new relay confirmation. A rebind now drops the relay leg's trust with the direct path's, as Go's `resetEndpointStates` clears a relay `bestAddr`, so a relay-only peer goes back to DERP at the next route rebuild, which runs every two seconds, and stays there until a relayed pong comes back over the new socket. Until that rebuild its packets are dropped, as a direct-only peer's already were after a rebind. Status reports that path as Go does: the new `StatusNode::peer_relay` holds a relay-only peer's confirmed peer-relay path in Go's `PeerStatus.PeerRelay` form (`ip:port:vni:N`), also as `peer_relay` in the tsnet LocalAPI `/status` JSON. `cur_addr` stays the direct address and `relay` the DERP region code, which a relay-only peer still carries (when one is known), as Go's `Relay` does. **API note:** `StatusNode::peer_relay` is a new public field, so code that builds `StatusNode` with a struct literal must set it (`None`).
* **runtime:** a Tailnet-Lock chain write no longer fails after repeated crashes. Each crash between a staging file's creation and its rename left `tka-chain.<pid>-<n>.tmp` behind, and a process that always starts with the same pid (pid 1 in a container) tries those names again, so after 9 such crashes the first chain write of each start failed with `AlreadyExists` and the node kept its older chain until a later sync wrote one. The runtime now removes stale `tka-chain.<pid>-<n>.tmp` stages (both parts numeric, as the writer names them) when it takes the profile directory's lease, when no live write can own one; other files in the directory are left alone ([#757](https://github.com/GeiserX/tailscale-rs/issues/757)).
* **runtime:** `tailscale::Device::send_file` refuses a peer that a received netmap withdrew, with `InternalErrorKind::NotFound`, as Go answers "node not found" for a peer missing from its netmap. It used to fall back to the caller's snapshot and dial its old peerAPI address, which control may have given to another node; the upload checks neither node ID nor node key, so the file could reach that node. A netmap replayed from the disk cache counts as received, as in Go. Before the first netmap the send still uses the snapshot. The send re-reads its peer through the peer tracker's new `RefreshPeer` message, which answers in one step with the row by control node ID, else the row by stable ID, else whether a netmap has arrived (`PeerRefresh`), so a netmap that lands during the send cannot split the lookups from the check.
* **dataplane:** a transport whose queue is closed (its task ended, for example a DERP region or a netstack at shutdown) now loses only its own batch, towards the underlay and the overlay. Before, the packet pump unwrapped the send and panicked, which stopped traffic to every peer.
* **runtime, control:** after an automatic re-auth, the tunnel, DERP, disco and relay pings and control RPCs now use the new node key, as Go does (`wgengine/userspace.go:888-899`). Before, the node registered and polled under the new key while the tunnel, DERP and disco kept the start-up key, so peers handshaking to the new key got no answer until a restart. Control RPCs follow the key in the latest `Persist`. The engine follows Go's `authReconfig` rule (`ipn/ipnlocal/local.go:6486-6489`): each time the bus accepts a map (its update and then its install), it takes the latest `Persist` key if that key is the map's self node key and the engine is not on it yet. If the latest `Persist` key is not the map's self node key, Go makes the engine keyless; here the engine keeps the key it has, because the tunnel has no keyless state. A map that waits for a Tailnet-Lock sync counts when the sync ends and the map is sent, and maps merged while they wait count once, with the later self key. A held map carries its own map's self key beside its update and install, and a merge of two keeps the later one. A map the bus does not take in full (the update or the install refused) or that a logout drops starts no engine switch. Control RPCs still use the key of its status's `Persist`, which they took when the status arrived. The switch runs in Go's order: the magicsock key cell, then the DERP configuration of every region, then the tunnel. The node key that disco and relay pings carry is written through the socket handle the runner takes when it starts, so a busy direct manager cannot delay the switch or the control statuses behind it. A failed DERP or tunnel step stops the switch and does not undo the steps before it; the next map whose self key is the new key runs all three again. The DERP step updates each region's configuration and does not wait for the old connections to close: each region worker drops its connection when it sees the change, then the home region dials under the new key at once and the others on their next send, as in Go. Restart behaviour is as before: the stored start-up key is loaded and tried, and persisting the new key is the next slice's.
* **control-serde, tka, runtime:** under an active Tailnet Lock, a peer control signed is admitted, live and from the netmap cache. A node's and a patch's `KeySignature` are decoded as Go decodes a `tkatype.MarshaledSignature` (a `[]byte`: padded standard base64 or a byte array); before, the bytes of the base64 text were checked, so every signed peer was dropped and the self node was reported locked out. A value Go's `json.Unmarshal` refuses fails the frame, as in Go. A patch's `null` or absent `KeySignature` keeps the signature and an empty one (`""`, `[]`) clears it (`map.go:660`), and a `Node` without one is encoded without the field (`omitempty`). `ts_tka` names a node key in Go's binary form (`np` and the 32 key bytes) when it checks or makes a signature, so a rotation's previous node keys and a signature this node makes match Go's. The node-key-signature decoder now reads a signature straight from its bytes and checks each field's shape at its head, instead of building a generic CBOR value first. Its bounds are the ones it already had, as Go's `cborDecOpts` (at most 16 nested signatures, no indefinite lengths, tags, duplicate keys or trailing bytes), and a signature it refuses still drops only that peer. Under an active lock the expiry pass no longer restores a key it broke (no verdict judged that key; the row stays expired until the next whole map or an authority change judges control's row again), so it cannot install a key the lock never verified, such as the pre-expiry key of a row the lock admitted only expired, or the key another row with the same stable id left behind. **API note (breaking):** `ts_control_serde::MarshaledSignature` is a `Vec<u8>` of the decoded bytes (was a borrowed `&[u8]` of the JSON text); `ts_tka::Authority::node_key_authorized`, `node_key_authorized_with_details`, `NodeKeySignature::sign_direct`, `sign_rotation` and `ts_tka::resign_nks` take the node key as `&[u8; 32]` (was `&[u8]`) and name it in Go's binary form themselves; `ts_control::ExpiryManager` has the new `flag_expired_peer_without_restore`. `NodeKeySignature::pubkey` holds that binary form (`np` and the 32 bytes) for a node key, so code that builds the struct itself must use it. `resign_nks` callers pass the raw 32-byte key where they passed the `np` form before. A signature the earlier `sign_direct` or `sign_rotation` made from a raw 32-byte key, as the engine's `tka_sign` did, names the raw key. Go never accepted such a signature, and the `ts_tka` verifier now refuses it too (`TkaError::NodeKeyMismatch`), because it compares the signature with the `np` form. A stored signature of this kind no longer verifies, even for a user of `ts_tka` alone: make it again.
* **runtime:** a peer's `PeerId` now names one control node ID and node key, as Go keys its peers by node ID and its magicsock endpoints by node ID and key. A node that rotates its node key, or a node key that reaches another node ID (a device re-registered as a new node, seen in a snapshot that drops the old row), is a new peer: the old `PeerId` is deleted and the new one reaches the tunnel with a fresh WireGuard session. The fresh session is a Rust choice: Go's WireGuard device is keyed by node key and keeps the session when only the node ID changes. A disco key the old peer advertised over TSMP stays with it, so the new peer starts from the disco key control gave it, where the old key used to be carried over by node key. A DERP region learned from the old peer's traffic goes with it too, as Go deletes its node-key DERP route when the node ID goes or the key changes. A changed stable ID under the same control node ID and node key keeps the `PeerId`; expiry, which breaks the key locally, and its extension keep it too, as the key control sent is kept with each row, while a key control sends with the bytes of a broken one is a new key; a row removed and added again gets a fresh one. Two node IDs that share a stable ID are two peers, and a lookup by stable ID returns the one with the higher node ID, then the other once that one leaves. A lookup by node key that two live peers share returns the peer the dataplane gives the key to, the one with the higher node ID; it used to return whichever was written last, and none once that one left. A tailnet IP, MagicDNS name or disco key that two peers hold resolves to the one that claimed it last, and to the other once that one leaves or drops it; before, the lookup returned nothing until the other peer was written again. A disco key held as active wins over one held as inactive: an inactive claim resolves only when no peer holds the key as active. A tailnet IP or active disco key that two peers sharing a node key both hold resolves to the peer the dataplane gives the key to, so whois names the peer the tunnel sends that address to, and a disco ping under the shared key is checked against that peer's node key. This holds when the peer that claimed it last has expired locally and its key is broken. The direct path sets each disco key's endpoints once per netmap, from that same peer, so a second peer holding the key cannot prune its path. `tailscale::Device::send_file` refreshes its peer by control node ID through the new `PeerByControlId` message, so a send to one of two peers that share a stable ID decides on that peer, not on the one a stable-ID lookup returns. When control has withdrawn that row, the send still refreshes by stable ID, so it goes to the node's new row and not to the old row's address. The unspecified placeholder address of a family a peer has no address in is not indexed. A peer whose old disco key another peer still uses as its active key leaves that key's direct-path state to the other peer when it rotates. Each row keeps its own expiry memo, as `ts_control::ExpiryManager` now keys it by node ID and stable ID instead of stable ID alone: two rows that share a stable ID each get back their own key when control extends their expiry, and the memo restores only the key control sent for the row. **API note (breaking):** `ts_runtime::peer_tracker::PeerDb::upsert` identifies a row by control node ID and node key instead of stable ID, and takes the node as control sent it, so its node key is the key control sent: an upsert with a new node key under a stored node ID returns a fresh `PeerId` and replaces that row, and two node IDs sharing a stable ID are two rows.
* **tunnel:** a persistent-keepalive interval above 65535 seconds, the most wireguard-go accepts (a `uint16` of seconds), is capped at 65535 seconds. A larger one, such as `Duration::MAX`, panicked when the timer was armed, at session start and when `upsert_peer` turned it on for a live session. Data staged before our initiation completed, and sent when the response arrives, now arms the "stopped hearing back" timer, as any other data send does in wireguard-go. Before, a peer that went quiet right after the handshake was not re-initiated until we sent more data. The empty packet that confirms a session with nothing staged is a keepalive and arms nothing.
* **runtime:** apply a peer snapshot to the tunnel so that a node key moving between peers never panics the dataplane with `nodekey collision`. A device that re-registers as a new node keeps its node key, and a fresh full map then deletes the old peer and adds the new one; the dataplane tried to install the new peer before it removed the old one. Now each peer that claims a key takes it from the tunnel peer the snapshot no longer gives it to, and an expired peer claims nothing. A key that two live peers hold goes to the one with the higher node ID, as Go builds its WireGuard config. The outbound routes and the inbound source filter follow the same choice, so a prefix both peers carry routes to the winner and the losing peer gets no routes. The other peer claims the key and its routes once the winner leaves.
* **runtime:** in TUN mode, answer a MagicDNS query whose response is too large for an IPv4 UDP packet (over 65,507 bytes, possible for a DoH answer or one fetched over TCP) with a short response instead: the same ID and question, `TC` set and no records, so the stub resolver retries over TCP. Building the reply packet used to panic, because it treated serialization as infallible; setting `TC` alone leaves the response as large as before.
* **runtime:** in TUN mode, answer an ICMP echo request to `100.100.100.100`, and an ICMPv6 echo request to `fd7a:115c:a1e0::53`, with an echo reply that keeps the identifier, sequence number and payload and carries valid checksums, as Go's TUN wrapper does (`filterPacketOutboundToWireGuard`). The pump used to drop both silently, so `ping 100.100.100.100` got no answer. As in Go, the echo is answered before the checksum checks that guard the DNS paths. Unlike Go, a fragmented echo request is not answered. Neither reaches the overlay. The IPv6 service IP still serves no DNS.
* **runtime:** in TUN mode, absorb a packet to `100.100.100.100` whose IPv4 header checksum is wrong, or whose TCP or UDP checksum is wrong when it is not a fragment, with no answer, as Go drops one before its netstack (`RXChecksumOffload`, `wgengine/netstack/gro/gro.go`). It used to be answered: a UDP/53 query got a DNS reply and an unserved TCP port got a RST. As in Go, both sums run over the raw bytes, and a UDP checksum of zero fails like a wrong one. A packet behind an IPv4 Authentication Header is absorbed with no answer too, whatever it carries and however it is summed: Go's decoder takes its protocol, 51, as it is and does not read past it (`decode4`, `net/packet/packet.go`), so Go handles it as neither TCP, UDP nor an echo request. The DNS-over-TCP wire test now checks the IPv4 header and TCP checksums of every packet the service netstack sends back through the TUN, and drops a bad one as the host would; they were already right, because the smoltcp interface takes smoltcp's default checksum handling when it is built, not the pipe's. The client netstack at the other end checks them too, so a bad SYN-ACK fails the test by timing out the handshake.
* **overlay-router:** drop every outbound packet to a Tailscale service IP, `100.100.100.100` or `fd7a:115c:a1e0::53`, before the route lookup, as Go handles both on the node before peer routing. A selected exit node's default route used to match them. In netstack mode the netstack owns `100.100.100.100` only, so a packet for the IPv6 service IP reached the router and went to the exit node; the TUN pump already absorbed both, and now the router guards both modes.
* **control, runtime:** deliver control's updates as one ordered stream of `ts_control::Status` (Go `controlclient.Status`), so a consumer that falls behind no longer loses map responses: through the `broadcast(32)` a consumer more than 32 behind silently lost the oldest, a peer removal among them. The client is now one run loop (Go `controlclient.Auto`) that reads its commands promptly, sends node-state updates one at a time with the latest state (a failed or stalled one is retried instead of ending the map poll), and answers c2n pings concurrently. It never waits for its consumer: when 64 statuses are held it pauses its map poll (frame reads, registration and the reconnect wait) rather than drop a status; the watchdog is not armed while paused. Go's map poll also waits for its consumer, up to 2 s per delta before it falls back to a full netmap; here the pause has no time limit. No status without a map is collapsed into another, as Go's `canSkipStatus` never skips one without a netmap (for maps, see the folded map below). A new login goal purges the old goal's undelivered login results, and a logout clears every undelivered status, login results included. Each status carries the backend's `Epoch` and each login result its `LoginGen`, and the runtime drops what an earlier goal or a logout made obsolete. Control time and consent URLs, keep-alives included, travel on a `Sideband` outside the stream, as in Go (a full consent-URL queue drops the new URL). The peer tracker still applies control's latest clock sample before it judges a netmap's peers. The runtime copies the sample to the tracker before it publishes the netmap, because the `Sideband` can reach the tracker later. The sample received last wins, even when control's clock stepped back, and a peer that the new offset puts past its expiry is flagged at once. `StateUpdate::control_time` is `None` for Go's zero time, which Go ignores. A poll that fails on a read or an undecodable frame is reported as a poll error, and a fresh session that control opens without a handle is no longer offered for resume. Logging out through the runtime now goes through the client: it moves to a new epoch, discards what it held from before, stops the map poll whether or not the expiry request succeeds, expires the node key control last accepted (as Go's `TryLogout`; a key a rotating login only proposed is dropped, and if its registration already reached control it stays registered until it expires, as in Go), and a login after it waits for the expiry request. If the client's command queue is full, the logout is not submitted: it returns `LogoutError::NetworkError` at once, the epoch does not move, the map poll keeps running and no expiry request is sent. This differs from an accepted logout whose expiry request fails, which still stops the map poll. Either way an error does not confirm deregistration, and the caller shuts the runtime down after the logout. **API note (breaking):** new `AsyncControlClient::start_registered`, `ControlHandle`, `Status` and its parts, `StatusReceiver` and `Sideband`. `connect` keeps its signature: its stream is the stream's map responses (keep-alives are no longer in it), and `auth_url_tx` is set and cleared as the client reads its statuses for that stream (a logout clears it too). Dropping that stream does not stop the client, as with the broadcast it replaces; a stream that is kept but not read makes the client pause its map poll. `AsyncControlClient::reauth` and `netmap_stream` are removed, and there is no broadcast to subscribe to. To submit a login, reserve a slot with `ControlHandle::try_reserve_login`, record a new `LoginGen` (`LoginGen::next()`), and call `LoginPermit::send` with that generation and the `LoginFlags`; dropping the permit submits nothing. For map responses only, read the stream `connect` returns. A consumer that needs login results, or control time and consent URLs (keep-alives' included), calls `start_registered` and reads its `StatusReceiver` and its `Sideband` (`control_time`, `consent_urls`): `connect` discards the `Sideband`.
* **control, runtime:** the control client folds every map response but a keep-alive into one map, as Go's `mapSession` does, and each map status carries that whole map (`MapChange::Rebuild` with a `ts_control::FoldedMap`, read through the new `ts_control::NetmapView`, whose lock state and display names follow Go's netmap) in place of the response itself. The fold keeps every field of Go's DERP regions and nodes, each packet-filter chunk's rules as control sent them beside the parsed form, and a node's `Hostinfo` as sent, its top-level members compared as Go's typed `Hostinfo` reads them (a node with none and one with `{}` stay apart, as do `Container: false` and an unset one; nested members are compared as sent) and encoded again as sent. An adjacent held map status that Go's `canSkipStatus` lets the later one skip becomes one with it, unless control sets `disable-skip-status-queue` (in `CapMap` or the legacy `Capabilities` list); the client pauses at four held maps, and a pause shows as a runtime health warning while the producer is paused, cleared when it resumes or its loop ends. The first response of a map poll, a keep-alive included, decides the session: anything but the resumed handle starts the map afresh, so a new session that sends no peers clears them, where the runtime used to keep the old ones; a new session whose first non-keep-alive response has no self node is refused, and a frame the client rejects (undecodable JSON, a corrupt zstd frame, an oversized length) means the next poll resumes nothing, as does a later response that names another map session (only the first names it). A full `Peers` list drops the response's patches, as Go's does. The runtime admits every folded peer set whole, or in place when the change qualifies for `update_delta`: the peer tracker flags expired peers before the Tailnet-Lock pass, so a peer expired on our clock no longer evicts the peer its rotation names, on a live map, or on a cold start's cache replay when the cache holds that peer (the cache stores the peers the runtime admitted, so it lacks a predecessor that a live successor rotated away); a change of the lock's authority admits its last peer set again, so a peer kept out under the old verdicts (a peer the newer chain signs) comes back without waiting for a peer change; under an unchanged authority, the expiry timer and a change of control's clock judge only the peers already installed, so a peer the lock filtered returns only with a map or an authority change, and a map admitted while control's clock is below the expiry pass's epoch, or against the skew floor, is never followed by an in-place patch; its key expiry is timed, and the netmap cache follows when that update is still current and caching is granted (the tracker reuses a lock verdict only while it remains in the memo and the node key, signature and authority are unchanged. An expiry pass can drop a filtered peer's verdict, so a later whole map can verify it again. A filtered peer can set the initial timer because Go reads expiries before filtering, but an earlier installed expiry re-arms it from installed rows alone); after a logout it admits nothing of the old session's set again; a legacy delta that restates a node id as another node replaces the old one; bus subscribers get a continuing map's peers as a row diff, and a peer whose inactive disco key alone changed is published; a new map session replaces the WhoIs user profiles, as Go's `netmap()` does; and a new session clears the DNS configuration, SSH policy, packet filter and DERP map it does not restate. A region a DERP map drops is parked: its connection closes, nothing is sent or dialed through it, routes through it are resolved again, and a map that restores it uses its current servers (as does a live region whose servers change) and sends nothing queued while it was withdrawn, however soon the restore follows. The Tailnet-Lock chain is the profile's own store: it is enforced from start-up, cache or no cache; it is written when a sync verifies a newer one, whatever the netmap grant, and only then adopted (a failed write keeps the old chain in force and on disk, and the directory is synced after the rename, a failed sync logged); control reporting the lock off (or a map session without `TKAInfo`, as Go reads it) turns it off only with a disablement secret the chain verifies (Go `ValidDisablement`), which removes the stored chain, and a secret that does not verify is asked for again at most once a minute, while a newer chain's first check runs at once; a sync that ends at the head already held writes and publishes nothing; a map that turns the lock on again while that check runs keeps the old authority in force until the new head syncs, which starts at once, and a map that reports the lock off during a sync is judged once the sync ends, against the chain it committed, so the held authority is released only when that sync committed none; `Device::tka_status` reports `None` for a map session without `TKAInfo`; control returning no genesis no longer turns it off; a logout, or a shutdown that completes, stops and joins a running sync before it hands the profile on; a runtime with a `netmap_cache_dir` fixes that path at start-up (absolute against the working directory then) and owns the directory for its lifetime through an exclusive OS lock on a permanent private `tka-chain.lock`, taken before it starts and released only when the runtime, its control runner and any chain write it admitted are done (a `graceful_shutdown` that returns `true` has released it, and, with or without a directory, the control runner has joined its sync; the runner's start-up, from reading the chain and the cached netmap to registration, now ends at shutdown, and the cache reader refuses a FIFO at its paths without waiting for a writer), so a second runtime given the same directory, under any spelling, fails to start with `ErrorKind::ProfileBusy` after a short wait (before it replays the cache or reaches control), while a directory or lock entry that cannot be created, vetted (private to this user, not a link) or locked starts the runtime with a warning, without a netmap cache and with the chain in memory, as with no `netmap_cache_dir`; a chain write admitted before a stop holds the lock until it has renamed into place or failed, so after a shutdown that timed out a runtime that takes the lock reads the chain that write left (one the write outlasts fails `ProfileBusy`), while a write not admitted before the stop is never made (this assumes the directory, the links among its ancestors and the lock entry stay in place from the start of a runtime's start-up until the lock's final release, as Go's filesystem chonk assumes exclusive, stable access, and holds for cooperating runtimes on a supported local filesystem, the directory private to this user on Unix); and no netmap cache discard deletes it (`NetmapCache::discard` now removes only the netmap), so a newer cache write can no longer suppress a chain change ([#725](https://github.com/GeiserX/tailscale-rs/issues/725)). A keep-alive after a refused frame no longer takes a cache acknowledgement ([#724](https://github.com/GeiserX/tailscale-rs/issues/724)). The netmap cache is discarded when, after a frame, its netmap differs from the fold in the self row, the peer ids, a row or user profile the frame touched, or the replayed non-peer state, or holds a value that does not decode, not only when its peer ids differ. Two map statuses the client merges still write the cache, and a removal that a newer write overtook still runs when that write failed. **API note (breaking):** `ts_runtime::ErrorKind` and `tailscale::Error` have a new variant `ProfileBusy`, so an exhaustive match must handle it; `NetmapCache::store_tka_chain` and `NetmapCache::discard_tka_chain` are removed (only the runtime writes the chain, under its lock); `MapChange::Frame` is replaced by `MapChange::Rebuild`; `MapResponse::health`, `DerpMap::regions` and `HomeParams::region_score` are now `Option`s, `None` for Go's `nil`; `ts_control::Node` has a new public field `extra` (`NodeExtra`, the rest of Go's `tailcfg.Node`), so code that builds a `Node` with a struct literal must set it (`Default::default()`); `ts_control_serde::HostInfo` has a new public field `raw` (`None` unless decoded inside a `Node`), so a struct literal must set it; `PeerUpdate` has a new variant `Rebuild`; the four-argument `connect`'s updates no longer carry per-frame fields (`session_handle`, `seq`, `ping`, `pop_browser_url`, `dial_plan`, `control_time` are empty), and each carries the DERP map, DNS configuration and SSH policy, empty when the map has none: control time and consent URLs come on `start_registered`'s `Sideband`, while the resume handle and sequence, c2n pings and the dial plan are handled inside the client.
* **runtime:** in TUN mode, keep every packet to a MagicDNS service IP off the overlay. A packet to the IPv6 service IP `fd7a:115c:a1e0::53`, or a packet to either service IP that is malformed past its fixed IP header, used to reach the overlay router, where a selected exit node's default route matched it. Both are now absorbed, as in Go. The IPv6 service IP gets no answer: it is not served, routed or registered with the host, and the host resolver is still given `100.100.100.100` alone (PORTING row 133). A UDP length of zero to quad-100 is absorbed too. DNS over TCP now closes the connection on a request longer than 4096 bytes, before it reads the body, as Go's `maxReqSizeTCP` does.
* **tunnel:** drop received datagrams shorter than 32 bytes silently, as wireguard-go does (`MinMessageSize`), before the handshake path and the session lookup. A Go peer on Linux under `NodeAttrNeverGSOEqualTail` (capability version 141) ends an equal-length GSO batch with a 1-byte `0x07`, and each one that reached the tunnel logged an error.
* **tunnel:** log a WireGuard datagram the tunnel rejects at debug level or below, never as a warning or an error, as wireguard-go does: a transport packet for an unknown session or one that does not decrypt, a handshake response that does not complete the handshake, a replayed initiation, an initiation that does not decrypt or comes from an unknown key, and anything else addressed to receiver id 0. A remote could fill the logs with them. The rejection leaves the tunnel state as it was.
* **tunnel:** drop a handshake initiation that arrives 20 ms or sooner after the last one accepted from the same peer, as wireguard-go does (`HandshakeInitationRate`), even when its timestamp is newer. The check runs after the replay check and before a session is allocated, for classic and hybrid handshakes, on the monotonic clock, and a dropped initiation does not move the window. A peer could otherwise make the responder allocate a session and send a response for every fresh initiation.
* **time:** `ts_time::Handle::cancel` on one thread no longer panics a `Scheduler::dispatch` of the same event on another: `cancel` took its strong reference to the event before locking the scheduler, while `dispatch` unwrapped each due event after unlocking. `cancel` now upgrades only under the lock, and `dispatch` unwraps every due event before releasing it. Every scheduler in this repository stays on one thread, so only other users of the public `ts_time` API could hit this.
* **tunnel:** run a peer timer's callback only if its event is the timer the peer currently owns. The scheduler takes a whole due batch out before any callback runs, and the events named only the peer and timer kind, so a timer that an earlier callback in the batch had cancelled or replaced still ran: a handshake that gave up after its last retry, with the "stopped hearing back" timer due in the same batch, was followed by a new initiation anyway (our give-up cancels that timer; wireguard-go's give-up does not, so this enforces our own rule). A peer's four timers (handshake retransmit, reactive and persistent keepalive, new handshake) now have one owner, and dispatch checks each event's exact identity against it immediately before running it, so a cancelled, replaced or removed peer's timer does nothing. A reactive keepalive that finds no session to send on now gives up its timer and the repeat it owed (our rule: wireguard-go's `expiredSendKeepalive` re-arms the timer for an owed repeat); it used to keep the timer, and later sessions then never armed one. Adds `ts_time::Scheduler::dispatch_with_ids`, `ts_time::EventId` and `ts_time::Handle::refers_to`.
* **tunnel:** keep a peer's keypairs in wireguard-go's three slots (`current`, `previous`, `next`) under one owner, whose transitions (initiator install, responder install, promotion of `next`, expiry, removal) each update the session index in the same step, as Go's `BeginSymmetricSession` and `ReceivedWithKeypair` do. A receive-side rekey no longer replaces an initiation in flight and leaks its id, and one refused for that reason no longer uses up the keypair's one attempt. A handshake retry or give-up keeps the keypairs that can still receive; give-up drops the staged packets and cancels the reactive keepalive, as in Go, together with the repeat that keepalive owed (our rule, as for a keepalive that finds no session). A responder keypair confirmed after our own initiation completed is no longer made current. Completing an initiation while a responder keypair waits retires the old `current`, and answering an initiation retires `previous`, so no key Go has retired still decrypts. In one receive batch, transport on `current` and `previous` is read before any handshake message, and a response to our initiation before transport on `next`, so a message in the batch no longer retires or promotes a keypair before the packets on it are read. A send-only expiry keeps the receive key. A handshake response is accepted only if it names the initiation's index. A keypair is boxed once and moves between slots as a pointer, so promotion and retirement no longer copy its keys, and dropping it wipes them where they live (with the default RustCrypto backend; the opt-in `ring-aead` backend's keys still cannot be wiped).
* **http, control:** the HTTP/2 client no longer holds its lock while it waits for a response, so a request is not held up by another whose future the caller has not polled. The map poll answered a c2n ping in the same loop as the post-connect Hostinfo update, so a ping that arrived while that update was in flight stalled the poll until the read watchdog restarted it. The c2n answer also keeps the ping URL's query, as Go posts to the URL as sent.
* **tunnel:** drop received transport frames whose counter is at or past `REJECT_AFTER_MESSAGES`, as wireguard-go's `ValidateCounter` does; only the send side enforced the ceiling.
* **runtime:** write the netmap cache (capability versions 135 and 149) from the netmap the runtime has installed, as Go does after `setNetMapLocked`, instead of storing each self-contained frame as the map poll read it. Every map-poll frame is folded into a `NetmapAggregate`, and the peer tracker acknowledges each update once it has applied it; only then is the aggregate written, with the peers the tracker kept after its Tailnet-Lock filter, and only while it is exactly the installed netmap. An installed update that cannot be written yet, because a newer frame is on its way, removes the older cache until that frame is installed. Before a new Tailnet-Lock authority is enforced the runtime tries to remove the cache, including on a cold start before control's first netmap is installed, and writes it again with the peers the tracker keeps under it; a removal that fails is logged, does not hold the authority back, and is tried again by the next discard, and a cold start still withholds cached peers the stored chain does not vouch for. Peer deltas, patches and self-only updates (a `CapMap` change, for one) now reach the cache, so once the write or removal for an update has succeeded, a cold start no longer replays a removed peer, a peer the lock rejected, or old node attributes, and a new map session with no peers empties the cached peer set. A write or removal that fails leaves the older cache, and a cold start replays it as it is when it was cached with the lock off and no lock chain is stored. A withdrawn grant drops the cache once installed, and a later grant in the same session writes it again. A frame the cache cannot fold also drops the cache once installed, and so does an update the runtime never acknowledged, once a later acknowledgement shows the gap; then nothing is written again until a map poll opens a new session. A removal that fails, or does not run, is tried again by the next one. If the older netmap is still on disk when the node restarts, and it was cached with the lock off while a lock chain sits beside it, a cold start withholds its peers until control answers. The cache also records this node's home DERP region on the cached self node and updates it when the home region changes (checked, as Go checks it, against the newest DERP map the node holds, here the installed or the newest one the aggregate folded; a change that map lacks is ignored, and one made while a refused map poll is skipped is not replayed), and a cold start makes it the relay's home before control answers. As in Go, a node without a live map poll keeps the home region it has rather than moving to one peers cannot learn of. `ts_control` exports `NetmapCacheWriter` and `NetmapCacheAck`. The runtime binds the writer to its profile lease (`NetmapCacheWriter::bind_owner`), so a write still queued when a shutdown times out is never made once another runtime can hold the directory, and an operation under way keeps the lease until its I/O is done, even when its caller is dropped. **API note:** `NetmapCache::observe` is removed; the map poll feeds the cache through `NetmapCacheWriter`. `StateUpdate` has a new public `netmap_cache` field, so code that builds a `StateUpdate` with a struct literal must set it (`None` for an update that did not come from the map poll). The consumer that installs an update must call `NetmapCacheAck::installed` or `installed_with_peers` on its `netmap_cache` once it is installed; an update never acknowledged is never cached. `disable-cache-network-maps` still overrides the grant, a deliberate difference from Go v1.106.0, which does not read it.
* **control-serde:** drop a `null` DERP region and read a `null` `Domain` as empty, as Go does, instead of failing the whole `MapResponse`; a control server that sends `"Regions": {"1": null}` (Go guards against Headscale doing so) used to end the map poll.
* **control:** remove the log-upload bearer token (`log-upload-auth`, capability version 151) from the self node before anything sees it, as Go does: no `StateUpdate`, `Status`, netmap watch, wire trace, decode-error log or `netmap.json` carries it, on a full netmap or on a self-only token refresh. Other capabilities are kept, and the declared version stays 125.
* **control:** send the node's advertised endpoints on every map request, not only on `SetEndpoints`; the post-connect Hostinfo, DERP-home, routes and hostname updates cleared them at control, leaving peers without a direct candidate.
* **control:** keep the routes and hostname set at runtime on every later map request and on the re-register after a reconnect; the next DERP-home or endpoints update, and every request after a reconnect, rebuilt them from the start-up config and reverted them at control.
* **control-serde:** read a peer's absent `Cap` as 0, as Go does, instead of this node's own capability version. A peer that reports none (a WireGuard-only peer such as a Mullvad exit node, or a node from an old control server) no longer passes the peer-relay and DNS-proxy version gates, and would not pass the hybrid-handshake one once 152 is declared. A `PeersChangedPatch` `Cap` now applies every nonzero value, as Go does (the undefined 1, 2 and 35 were dropped), and a `null` one is "no change" instead of a decode error. Adds the capability-version constants 134-152; the declared version stays 125. **API note:** `CapabilityVersion::default()` is now `CapabilityVersion::ZERO` (0, Go's zero value), not `CURRENT`, so code that builds a `MapRequest` or `RegisterRequest` from `Default` must set `version: CapabilityVersion::CURRENT` itself. Every sender in this tree already does.
* **control:** read a node's `KeyExpiry` of Go's zero time (`0001-01-01T00:00:00Z`) as no expiry, as Go does (`tailcfg.go:404`, `expiry.go:104`). A control server built on an older `tailcfg` sends that value for every node that does not expire. It was read as a date in the past, so the expiry pass flagged each such peer expired, cleared its endpoints and home DERP region and broke its node key, and `Node::key_expired` reported a self node with no expiry as expired. A `PeersChangedPatch` with that value now clears the peer's expiry, as Go's `mut.KeyExpiry = *v` does, and a cold start from the netmap cache reads it the same way.
* **control-serde:** write the three hardware-attestation fields of `MapRequest` (capability version 130) as Go does: `HardwareAttestationKey` as `hwattestpub:<hex>` (the new `HardwareAttestationPublic`, a 65-byte uncompressed P-256 point), the signature as base64 and the timestamp as RFC 3339 with Go's nanosecond form; each is omitted when unset, and decoding follows Go's `encoding/json`. They were JSON integer arrays, and the timestamp had chrono's fraction (`.123400` where Go writes `.1234`). This client has no hardware key and still sends none of them. Tests now show that the `default-auto-update` attribute and top-level `DefaultAutoUpdate` (131) and the app-connector attributes (143, 150) decode and change no request, route or state. The declared version stays 125. **API note:** `MapRequest::hardware_attestation_key` is now a `HardwareAttestationPublic`, `hardware_attestation_key_signature` a `Vec<u8>` (empty when unset).
* **control:** open a new map session after a frame that does not decode (#716). The next poll used to offer the old session handle and sequence number; control resumed that session, and when the netmap cache had refused one of its frames it refused the whole resumed poll, so it stopped following the netmap. A frame the client cannot decode still ends the poll and is not installed, as in Go. A frame the client decodes but the cache's netmap refuses is still installed, as Go installs it; only the cache is removed, and the new session's netmap writes it again.
* **control:** let the cached home DERP region follow the node again after a change to a region the DERP map lacks (#726). That change is still ignored, but the runtime has already moved there, so the next change starts from it; the writer compared it with the region it had recorded and ignored every later change as stale. The stale check now compares with the live home region.
* **runtime:** under Tailnet Lock, a map that turns the lock on while no chain is in force waits for the lock's sync, and its peers are filtered by the chain that sync commits, as Go runs `tkaSyncIfNeeded` before `tkaFilterNetmapLocked` (`ipn/ipnlocal/local.go:2107`, `:2131`). Before, the peers were installed with no signature check until the sync committed: on a start with no stored chain, an unusable profile directory or a stored chain that does not verify, and after a restart in the middle of a lock change (a verified disablement removed the old chain while control already reported a new lock) (#752). The map stream keeps running while the control runner holds the maps, and the runner merges each held map into the one before it, as Go's status queue keeps only the newer of two netmaps (`canSkipStatus`, `control/controlclient/auto.go:797-835`), so a long sync on a large tailnet holds one peer set, not one per frame. If the bootstrap fails (its endpoint does not answer, or the genesis does not verify) or control returns no genesis, the held maps are installed with no check, and the next map waits for the retry. This matches Go then (`ipn/ipnlocal/tailnet-lock.go:189-197`); when the bootstrap succeeds and a later step of the sync fails, Go filters with the genesis chain, and so does this runtime (#781). A logout drops the held maps. **API note:** `ts_control::NetmapCacheAck::absorb` is now public, for a consumer that merges held updates.
* **runtime:** under Tailnet Lock, a first sync whose bootstrap verifies and whose later step fails (the offer round trip, or AUMs control sends that do not verify) now commits the genesis chain, and the maps held for that sync are filtered by it (#781). Go sets `b.tka` to the genesis chain (`ipn/ipnlocal/tailnet-lock.go:578`) before `tkaSyncLocked` runs (`:423-426`), so it filters the same netmap with it (`ipn/ipnlocal/local.go:2131`). Before, the sync returned the later error and committed nothing, so the held maps went out with no signature check and a peer the genesis keys do not sign was installed. The failure is logged. A later map whose head differs from the genesis starts the sync again; one at the genesis head starts none, as Go syncs only when `b.tka`'s head differs from the netmap's (`tailnet-lock.go:423`).

### Performance

* **control:** zstd map-poll frames decode with zrip instead of ruzstd, 3.7-4.8x faster (1.3-2x with the `MapResponse` parse). The 64 MiB output bound, Go's 512 MiB window limit and checksum verification are unchanged.
* **exit node:** forwarded TCP flows run without Nagle, the underlay UDP sockets ask for Go's 7 MiB buffers, netstack egress goes out in batches of up to 64 packets, and the netstack tracks 32 receive holes for uploads. Kernel receive batching, splice coalescing, targeted replay and Apple connected UDP sockets are opt-in experiments, off unless their variable is `1`.
* **runtime:** the peer tracker no longer waits for netmap cache writes (#715). It hands each acknowledgement, with the peers it installed, to an ordered worker in the cache writer, which serializes the netmap outside the writer's state lock and writes it; with 20,000 peers that took about 32 ms per update on the tracker. A burst of queued writes serializes the netmap once. The removals on a withdrawn grant and a missed update are still performed before the tracker moves on, as Go performs them, and `Runtime::graceful_shutdown` waits for the queued writes within its timeout: a shutdown that times out can leave the older cache on disk. A write the worker reaches after a newer frame was folded removes the cache instead, until that frame's acknowledgement writes it. **API note:** `NetmapCacheAck` gains `submit_installed_with_peers` (async; it waits only for those removals), `submit_installed_peers_changed` and `flush`; they need a Tokio runtime. `ts_runtime::peer_tracker::FlushNetmapCache` is new.
* **runtime:** install a map frame that only changes known peers' endpoints, home DERP region, online state or last-seen time in place, as Go's map session hands its backend node mutations instead of a whole netmap (`tryHandleIncrementally`, `control/controlclient/map.go:277-355`). Since #740 every such frame ran the whole admission again: expiry, the Tailnet-Lock verdicts and the rotation check over every peer. On the `map_frame` bench from #772, at 1,000 and 5,000 peers, a frame now costs 1.5x less with the lock off and 1.7-1.9x less with it on. Any other change in the frame, control's `disable-delta-updates` attribute, a new lock authority, a change of control's clock, a key that expired since the last admission, and a last admission made while the clock was below the expiry floor (where the expiry pass skips every peer, as Go's `flagExpiredPeers` does) still run the whole admission. A peer the lock kept out stays out, as Go skips a mutation for a peer its lock filtered (`ipn/ipnlocal/node_backend.go:1203-1214`).

## [0.78.0](https://github.com/GeiserX/tailscale-rs/compare/v0.77.3...v0.78.0) (2027-01-02)


### Features

* **appc:** expose RouteInfo readback, initial route seeding, watch channel, and stricter DNS route filtering ([ea744f4](https://github.com/GeiserX/tailscale-rs/commit/ea744f4a88e9c09f5891d2324ef1a44ba70a902e))
* **appc:** learn IPv6 AAAA records and advertise IPv6 and 4via6 policy routes ([54417cd](https://github.com/GeiserX/tailscale-rs/commit/54417cddadfd4704c453c094511797b8d0c59d97))
* **relay-server:** expose last bind error and control-disable state on RelayServerStatus ([2a3d3a0](https://github.com/GeiserX/tailscale-rs/commit/2a3d3a01a2107d2c8f69b4b3a2070e7b37cbcba7))


### Bug Fixes

* **appc:** advertise only routes that carry traffic, and keep the newest snapshot ([38da759](https://github.com/GeiserX/tailscale-rs/commit/38da759630f121d7ff0761ec407ad7e6de3af8eb))
* **appc:** allow RFC 1918 DNS learning and 4via6 policy routes, count refused addresses ([9c70038](https://github.com/GeiserX/tailscale-rs/commit/9c70038127262c98bcbf3877a573cea49d166bb2))
* **appc:** coalesce rapid app connector route pushes to control ([0295f02](https://github.com/GeiserX/tailscale-rs/commit/0295f02ef35bf1271bf50c6d849a2c1e44168d35))
* **appc:** refuse domain names containing control characters ([251f66e](https://github.com/GeiserX/tailscale-rs/commit/251f66efa01cb556ac6eae0483cb4ddd2cee6e23))

<!-- changelog.d -->
### Change details

* **app connector:** A node with `advertise_app_connector` now also learns the IPv6 addresses of its apps and
  advertises them. It can also advertise the 4via6 routes of the tailnet policy. Before, it learned IPv4 addresses
  only.
  * `Device::app_connector_route_info` gives what it has learned, and `Device::watch_app_connector_routes` tells
    when that changes. Store it and set the new `Config::app_connector_initial_routes` at the next start: the
    routes are then there before a peer asks for a name again.
  * `Device::advertised_routes` gives all routes that the node advertises now.
  * It no longer advertises link-local and reserved addresses, also if the policy or a DNS answer names them. A
    route from the policy that contains such a range is refused as a whole. A 4via6 route must be at least a `/96` and
    have a site ID of at most 65535. From DNS answers, it no longer learns addresses of the tailnet.
  * When many names are learned at once, it sends control at most about four updates in a second.
* **relay server:** `RelayServerStatus` has two new fields. `last_error` has the error if the server could not
  open its port, and `disabled_by_control` tells that control keeps it off.
<!-- /changelog.d -->

## [0.77.3](https://github.com/GeiserX/tailscale-rs/compare/v0.77.2...v0.77.3) (2027-01-02)


### Bug Fixes

* **control:** pause between map polls that end soon after their netmap ([b0cafe9](https://github.com/GeiserX/tailscale-rs/commit/b0cafe98b7cecf1d7918548fd880d57c11afab6f))
* **control:** show that a new login waits for approval ([5cc43cd](https://github.com/GeiserX/tailscale-rs/commit/5cc43cdfc3bfb633e7332a7168ef2e797ebdd6f7))
* **exit-node:** log an exit node that cannot be used once ([c91700a](https://github.com/GeiserX/tailscale-rs/commit/c91700a1a87701fd261cf5c0d25994b7dd66cc60))
* **netstack:** abort queued and half-open connections when closing a TCP listener ([f206078](https://github.com/GeiserX/tailscale-rs/commit/f206078a8ce3e6b40c90ae95152ebfa0324c3459))
* **tun:** keep the warning about a bypassed exit node up to date ([7048d5b](https://github.com/GeiserX/tailscale-rs/commit/7048d5beb85a81a09c988a39edc4b5b24e4cadd4))

<!-- changelog.d -->
### Change details

* **exit node:** The warning in the log about an exit node that cannot be used comes once, not with each network map.
* **health:** In TUN mode, the warning `exit-node-bypassed` follows a new selection of the exit node at once, also if
  the host refuses the routes at that moment.
* **netstack:** Closing a TCP listener now resets (`RST`) queued and half-open connections that were
  never accepted instead of gracefully closing them. Before, a peer whose handshake was still in
  flight when the listener closed could hang with neither data nor EOF. Connections that were
  already accepted before the listener closed stay open.
* **state:** A running node that logs in again, and whose login an admin has to approve, now says so: its state is
  `NeedsMachineAuth` until the approval. Before, it stayed `Running`.
* **control:** A removed node no longer asks the control server for its network map without a pause while it waits for
  a login. This was so in 0.77.2 with Headscale 0.29.
<!-- /changelog.d -->

## [0.77.2](https://github.com/GeiserX/tailscale-rs/compare/v0.77.1...v0.77.2) (2027-01-02)


### Bug Fixes

* **control:** a removed ephemeral node logs in again once ([d8eec20](https://github.com/GeiserX/tailscale-rs/commit/d8eec20e2e44e2de3aca9979fa2e67675294dcab))
* **control:** a removed node waits for a login ([9b47433](https://github.com/GeiserX/tailscale-rs/commit/9b474335596b0124c228a8e9f781af640ef96bb0))
* **direct:** find a peer that started again when no relay works ([781837e](https://github.com/GeiserX/tailscale-rs/commit/781837ebc194cbea97ed1fe2ebbc99868edee045))
* **packetfilter:** set the filter for block_incoming at the start ([c9ef309](https://github.com/GeiserX/tailscale-rs/commit/c9ef3094a6fcb605a5aba1f033370cfae5c6847f))

<!-- changelog.d -->
### Change details

* **packetfilter:** With `block_incoming`, the packet filter is in place from the start.
* **direct:** A peer whose program starts again is found again where no relay works. Before, a node that had a direct
  path to it went on with the peer's old key, and could not reach it any more.
* **control:** A node that control removed from the tailnet now says so: its state is `NodeRemoved`, or `Expired`
  with a newer Headscale. It waits for a login, as a Go node does. Before, a node registered again each
  time it connected to control again.
  * With a valid auth key, a removed node came back by itself. This is now only so for an ephemeral node: it logs
    in again one time for each removal. While Tailnet Lock is on, the auth key must be signed for the lock. To keep
    such a node out, also revoke its auth key.
  * Without one, it stayed in its old state and asked control for a new login URL again and again.
* **control:** When an admin takes back the approval of a node that runs, its state is now `NeedsMachineAuth`.
  Before, it stayed `Running`.
* **exit node:** In TUN mode, a removed node gives the host its own routes and DNS servers back, as a node with
  an expired key does. Its traffic then does not go through the selected exit node. `Status::health` has the new
  warning `exit-node-bypassed` in both cases, and after a logout.
<!-- /changelog.d -->

## [0.77.1](https://github.com/GeiserX/tailscale-rs/compare/v0.77.0...v0.77.1) (2027-01-02)


### Bug Fixes

* **packetfilter:** follow Go for block_incoming ([472079a](https://github.com/GeiserX/tailscale-rs/commit/472079af7bb986c50b462f08a12b558d4b534ea3))

<!-- changelog.d -->
### Change details

* **shields up:** With `block_incoming`, a node now also refuses new connections of peers through the routes that it
  advertises, as a Go node does: to its subnets, and to the internet if it is an exit node. It then does not
  answer the DNS questions of peers either. Replies to what the node opened still arrive.
<!-- /changelog.d -->

## [0.77.0](https://github.com/GeiserX/tailscale-rs/compare/v0.76.2...v0.77.0) (2027-01-02)


### ⚠ BREAKING CHANGES

* **exit:** a default route in `advertise_routes` no longer makes a node an exit node: set `advertise_exit_node`. A node with `peerapi_port` that is neither an exit node nor an App Connector answers the DNS questions of peers with the HTTP status 403.

### Bug Fixes

* **exit:** answer the DNS questions of peers also without accept_dns ([28311bf](https://github.com/GeiserX/tailscale-rs/commit/28311bf9dd013350d583f22338e00e34a77fcb18))
* **exit:** answer the DNS questions of peers with the host's DNS server ([54fe0a4](https://github.com/GeiserX/tailscale-rs/commit/54fe0a42121fbcdefc930e45a897d84ceffaf268))
* **exit:** carry internet traffic only while the node is an exit node ([68df594](https://github.com/GeiserX/tailscale-rs/commit/68df59418293b8a20c70d98d3340625f6abdbbf2))
* **exit:** keep the addresses that peers visit out of the log ([1211346](https://github.com/GeiserX/tailscale-rs/commit/12113461993eda4de0f78d943b67bd4dc81ab728))
* **forwarder:** end open flows when their route is removed ([e6557ed](https://github.com/GeiserX/tailscale-rs/commit/e6557edb78eaeff3376ba0e0d91252392dfc424d))
* **forwarder:** end the real connection before the half-open reset ([91699da](https://github.com/GeiserX/tailscale-rs/commit/91699da1e2daddce2f658f2b8557f65052804481))
* **netstack:** drop unread data in the abort of one stream ([186467f](https://github.com/GeiserX/tailscale-rs/commit/186467f49b2f72a926c28133be4ff7e2fc6c8498))
* **netstack:** keep an aborted connection until its reset is out ([689aeae](https://github.com/GeiserX/tailscale-rs/commit/689aeae5d039e40b47b27b3031fa26dae34dbe44))

<!-- changelog.d -->
### Change details

* **forwarder:** A route that you stop to advertise now ends the open connections that it carried, and those
  that are still being made, also while control cannot be reached. This is so for
  `Device::set_advertise_routes` and `Device::set_advertise_exit_node`. Before, they went on. Connections that
  another advertised route covers go on.
* **exit node:** A node lets the traffic of peers out to the internet, and answers their DNS questions, only
  while it advertises itself as an exit node (`advertise_exit_node`). `forward_exit_egress` alone is not
  enough any more.
  * A default route in `advertise_routes` is dropped with a warning. Use `advertise_exit_node`.
  * Any other node answers the DNS questions of peers with the HTTP status 403, also for names of the tailnet. An
    App Connector answers as before.
* **exit node:** A node with `accept_dns` off now answers the DNS questions of its peers, as a Go node does.
  Before, it refused them.
* **exit node:** The DNS questions of peers now go to the DNS server of the host, as on a Go exit node. Before,
  they went to the DNS servers of the tailnet unless `exit_node_dns` was set. So a name can now have another
  answer, and names with split DNS in the tailnet resolve only if the server of the host knows them. If the
  host has no server, those of the tailnet answer as before. `exit_node_dns` still comes first, and an
  `exit_proxy` still keeps the questions away from the host.
* **logging:** The log of an exit node no longer names the peers and the addresses that they visit, except at the
  debug level. A warning without them, at most once a minute, tells that connections to the internet fail.
  Failed connections of a subnet route are logged as a warning with both addresses. The line for a destination that is not advertised
  is at the debug level too.
<!-- /changelog.d -->

## [0.76.2](https://github.com/GeiserX/tailscale-rs/compare/v0.76.1...v0.76.2) (2027-01-02)


### Bug Fixes

* **auditlog:** keep a record that a stopped logger would overwrite ([54d347b](https://github.com/GeiserX/tailscale-rs/commit/54d347bd81742d563bc4e7beab4f6066de56e23e))
* **auditlog:** keep the text of users out of the error for a corrupt queue ([d9aa11e](https://github.com/GeiserX/tailscale-rs/commit/d9aa11e615145c6845b408e80842fa64be80282b))
* **auditlog:** never send a record to the admins of another tailnet ([9799b91](https://github.com/GeiserX/tailscale-rs/commit/9799b91e852a4c039278b7e415ca6de110e78a5b))
* **auditlog:** send a record only once when the logger stops ([6447e9f](https://github.com/GeiserX/tailscale-rs/commit/6447e9f7a9af915c58881b7e775c7a1c787d2f5e))

<!-- changelog.d -->
### Change details

* **audit log:** `Device::send_audit_log_as` sends a record only while the node has the node key that you name.
  Without it, a login to another tailnet could send a waiting record to the admins of that tailnet.
  * An `AuditLogger` that was stopped during a slow save no longer overwrites a record that the next logger of
    the same store has just saved.
  * `delete_audit_records` deletes the records of a profile. An `AuditLogger` that was stopped during a slow save
    does not bring them back.
  * `AuditLogger::enqueue` and `AuditLogger::start` now wait while another logger of the same store loads or
    saves.
  * `AuditLogger::flush_and_stop` waits for a send that is under way, up to its timeout. Before, it always
    cancelled the send and repeated it, so an admin could see the record twice. A send that is not done at the
    timeout still ends there, and the record is sent again after the next start.
  * The error for a corrupt queue file names only the line and the column. Before, it could quote what a user
    wrote. The `source` of `AuditStorageError::Corrupt` is now always of the category `Data`, so its `is_eof()`
    and `is_syntax()` are false.
<!-- /changelog.d -->

## [0.76.1](https://github.com/GeiserX/tailscale-rs/compare/v0.76.0...v0.76.1) (2027-01-01)


### Bug Fixes

* **direct:** reach a new peer without a working relay ([5425292](https://github.com/GeiserX/tailscale-rs/commit/542529220312c9a2c0135fe8da31ba682302a5bb))

<!-- changelog.d -->
### Change details

* **direct:** The first connection to a peer now comes up over a direct path when the relay does not work.
  Before, a node looked for a direct path only after it had sent data, and the handshake before that went
  only through the relay. A node whose relay is blocked, broken or not connected yet could not reach a new
  peer at all, although both had an address that works.
  * A packet that waits for a handshake now starts the search, and so does the answer to a handshake.
  * A connection that stays idle while its direct path goes away comes back in the same way. Before, a node
    without any relay did not find a new path for it.
  * Keepalives alone still start no search for a peer that is away.
<!-- /changelog.d -->

## [0.76.0](https://github.com/GeiserX/tailscale-rs/compare/v0.75.1...v0.76.0) (2027-01-01)


### Features

* **dial:** let a program dial inside tokio::spawn, and look up an address without a connect ([99e0dfa](https://github.com/GeiserX/tailscale-rs/commit/99e0dfa3b40584826813dba4caeea4c3666c64c7))


### Bug Fixes

* **dns:** keep the EDNS record in the short answer to a query with options ([abab300](https://github.com/GeiserX/tailscale-rs/commit/abab3004a01861ebb7e3c85076c23363230161a1))
* **dns:** truncate UDP answers over the client's size limit ([c6f7c26](https://github.com/GeiserX/tailscale-rs/commit/c6f7c26f7fd38219a5aecf7a53df7448f66e82d5))
* **magicsock:** reject stale peer relay challenges ([36f8f61](https://github.com/GeiserX/tailscale-rs/commit/36f8f61c3deaf682d329091b6b8f3b320804c0d2))
* **tunnel:** count the time the system slept in a keypair's age ([e7b966a](https://github.com/GeiserX/tailscale-rs/commit/e7b966a1a4a1a5ce49fc7841a70c5281cd2d54c2))
* **tunnel:** expire a session before the handshake after a long sleep ([626efed](https://github.com/GeiserX/tailscale-rs/commit/626efedaacfea0694758e9b880982aa1cb4265d9))

<!-- changelog.d -->
### Change details

* **dial:** The futures of `Device::dial`, `dial_tcp` and `dial_udp` are `Send`, so a program can use them
  inside `tokio::spawn`. Before, such a program did not compile.
* **dial:** `Device::resolve_dial` gives the address that `Device::dial` would connect to, without a connect.
* **dns:** An answer that is larger than a program accepts over UDP now comes back without records and with
  the "truncated" mark, so the program asks again over TCP. Before, the node sent the whole answer with that
  mark. Such a packet can get lost, or a resolver in between can cut it in the middle of a record.
  * The limit is 512 bytes, or the size that the question names. A named size below 512 counts as 512.
  * `Device::query_dns` has no such limit any more. Its answer no longer has the "truncated" mark only
    because it is larger than 512 bytes.
* **tunnel:** After a long sleep of the system, a node sent its first traffic with keys that the peer had
  already dropped. The traffic stopped for about 15 seconds. Now the node starts a new handshake at once.
  This was so on Linux, Android and Apple systems, where the clock of the node stops during sleep.
  * The state of the session no longer says "established" during that handshake.
  * If the clock of the system is set forward, a new handshake can start early.
<!-- /changelog.d -->

## [0.75.1](https://github.com/GeiserX/tailscale-rs/compare/v0.75.0...v0.75.1) (2027-01-01)


### Bug Fixes

* **dns:** ask a local DNS server on the interface of the route ([05cda4c](https://github.com/GeiserX/tailscale-rs/commit/05cda4c8860d1479755e6672f9ccbb0bd3542f69))
* **linux:** keep the address although a route of the start stays ([8544bf1](https://github.com/GeiserX/tailscale-rs/commit/8544bf1ba4ac2e9250b18f3389c8256d1d9a85ff))
* **linux:** keep the host closed when a start fails after a crash ([53756c6](https://github.com/GeiserX/tailscale-rs/commit/53756c684748a2bea411a37469b5b33dbdf980fb))
* **linux:** leave the old routes also where the start knows less ([64b9fcd](https://github.com/GeiserX/tailscale-rs/commit/64b9fcde12c7ce497a866a19df145431410d0c43))
* **netns:** keep the scope id in the lookup of a route ([58cfeaa](https://github.com/GeiserX/tailscale-rs/commit/58cfeaa5923cd44a6245cf1c40b868b04c1efe43))

<!-- changelog.d -->
### Change details

* **linux:** A node on a persistent TUN interface crashed while it used an exit node, and the next start failed.
  The stop of that start then let the traffic of the host out directly, without the exit node. This no longer
  happens: after a start that fails, the routes and policy rules of the crashed node stay.
  * **Before you upgrade:** the host now stays off the network after such a failed start, until a start works.
    This is on purpose, and the log says so. If the node is sure whose routes these are, the log also says how
    to go online without the exit node. If not, see "A start that fails after a crash" in `docs/caveats.md`.
  * On a kernel without policy routing, a node with an exit node no longer starts if it cannot read the main
    route table. It could not tell which routes were there before.
  * New: `HostNet::address_was_there` and `AsyncTunTransport::had_address`, for a program that uses the host
    networking directly.
  * An error of a start no longer says that traffic goes around the exit node if the node has not looked.
* **dns:** With an exit node in use and LAN access on, a question to a DNS server on the local network now
  leaves by the interface that the routes of the host lead to. Before, the node took the interface from its
  source address, and that can be another one.
  * If two interfaces have the same address and subnet, the node now asks the server where the route leads.
    Before, it did not ask. This is new on Linux and macOS, not on Windows.
  * **Before you upgrade:** a host with a routed bridge, a point-to-point link or two cards in one network can
    get no answer from its local DNS server where it got one before. That is so if the route to the server
    leads through an interface with no address, with the address of another one, or outside the subnet of the
    server. On Windows it is so if two interfaces that are up have the address that the host uses for the
    server. The log names the server, the interface and the reason, for a server over HTTPS only at the level
    `debug`.
  * `ts_netns::interface_of_route` is new for Linux and macOS. It needs no root rights.
<!-- /changelog.d -->

## [0.75.0](https://github.com/GeiserX/tailscale-rs/compare/v0.74.0...v0.75.0) (2026-12-31)


### Before you upgrade

Your code does not have to change for this version. These changes can affect a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscale-rs/blob/v0.75.0/UPGRADING.md#0750) has the details.

- If your program gets TLS certificates, the node now asks the certificate authority (CA) when to renew one. It can renew earlier than before, for example if the CA must revoke the certificate.
- This is about an exit node with LAN access. The node now asks a DNS server on the local network only through the interface that the host uses for it. If the routes of the host lead to the server through another interface, the node does not ask it.
- On a Linux kernel without policy routing, look for old routes if version 0.74 or older crashed there in TUN mode. The first start can log a warning for each one that is left. Use a command from such a warning only before the node starts, or while it is stopped.

### Features

* **tls:** renew a certificate when the CA says so ([cd9dbf1](https://github.com/GeiserX/tailscale-rs/commit/cd9dbf1ab0f698e63294e8cb86e3fd731a3a7a52))


### Bug Fixes

* **dns:** do not guess between two interfaces with one address ([b58b38a](https://github.com/GeiserX/tailscale-rs/commit/b58b38a3a24d8a3476c67ee731bef3c75105c34b))
* **dns:** keep a question for a local DNS server on its network ([80dc89f](https://github.com/GeiserX/tailscale-rs/commit/80dc89f4dfc6444c6ebe80804b58b07d069af642))
* **linux:** do not wait for IPv6 because of a route on another interface ([4531961](https://github.com/GeiserX/tailscale-rs/commit/4531961995ce9b307807ca856c75f1bb1471fd9c))
* **linux:** give a command only if it fits no other route ([b7ff5b6](https://github.com/GeiserX/tailscale-rs/commit/b7ff5b6a70a8d57eec45e507aeedfdbe033264ed))
* **linux:** give no command if ip shows no protocols ([4fbfaf3](https://github.com/GeiserX/tailscale-rs/commit/4fbfaf3e7387548be2321098d94aa791617656f5))
* **linux:** give no command that can remove a route of the node ([450dfdb](https://github.com/GeiserX/tailscale-rs/commit/450dfdb408b39a56f7627a7141cb87332b5a8cee))
* **linux:** let the last look at the IPv6 table count ([35a66e0](https://github.com/GeiserX/tailscale-rs/commit/35a66e0d3d3671480e2fe308803b0cf0e4a516d0))
* **linux:** look at the main table again after a stop ([bb06254](https://github.com/GeiserX/tailscale-rs/commit/bb062540b23a2bcb8937e30e27f8126e95ef54e2))
* **linux:** name no command that can hit a next hop object ([a34e94f](https://github.com/GeiserX/tailscale-rs/commit/a34e94fe180a27569a826afaf9869ccd0297c6d6))
* **linux:** take over the routes that a crash left in the main table ([8fa44b8](https://github.com/GeiserX/tailscale-rs/commit/8fa44b8bf876eafb12fc9e9e8c2baabb9a78b6a3))
* **linux:** try late IPv6 rules again after a crash without IPv6 routes ([96d7196](https://github.com/GeiserX/tailscale-rs/commit/96d7196f13cc9ec1c3dcb7e19145879b2a2026d9))
* **tls:** ask again whether the name is ours after the stored certificate is read ([83ecc58](https://github.com/GeiserX/tailscale-rs/commit/83ecc586b7c4a293249a6682992ca73c6fbf2042))
* **tls:** hold the lock of a name until its certificate is on disk ([fc00f4d](https://github.com/GeiserX/tailscale-rs/commit/fc00f4daddec6379f98cdac44827ee2fc633d057))
* **tls:** keep a rate limit and a due renewal when a stored certificate is taken ([478be30](https://github.com/GeiserX/tailscale-rs/commit/478be30e155c441e5e1bfef104f046efaccd6e1b))
* **tls:** leave time for a renewal, and do not wait for names of others ([98c1c75](https://github.com/GeiserX/tailscale-rs/commit/98c1c753088a015a45e387e4d7d3b68408b6fd9f))

<!-- changelog.d -->
### Change details

* **tls:** A node now asks the CA when to renew a certificate (ACME Renewal Information, RFC 9773). It
  renews at a random time in the window that the CA names, so it also replaces a certificate that the CA
  must revoke. Without an answer, it renews after two thirds of the lifetime, as before. The order names
  the old certificate, so Let's Encrypt does not count it for its rate limits.
  Go asks once per certificate and process. This node asks again when the CA says so, one hour to one day
  later. The CA can also want a renewal before two thirds of the lifetime. Then, unlike Go, the node waits
  until the certificate is 24 hours old, or a tenth of its lifetime if that is shorter. Without this limit,
  a faulty CA could make a node order without end. If the window ends with the certificate, the node
  renews the same time before that end, so that it can try again after an error.
* **tls:** `CertIssuer` has two new methods with defaults, `renew` and `renewal_info`. An issuer of your
  own works as before.
* **tls:** A caller can stop waiting while its new certificate is written. The next caller now waits for
  that write and orders nothing. A stored certificate no longer ends a rate limit of the CA.
* **dns:** With an exit node in use and LAN access on, a DNS server on the local network is asked outside the
  tunnel. Such a question no longer follows the host to another network. It is held to the address and the
  interface that the host uses for the server. This is so for UDP, TCP and HTTPS. If the routes lead out of
  another interface, the node does not ask the server. Go follows the routes of the host there.
  If you select an exit node while a question to such a server is under way, that question now ends. A kept
  HTTPS connection from before is not used again.
* **linux:** On a kernel without policy routing, a node in TUN mode now takes over the routes that a crash
  left in the table `main` on a persistent TUN interface. Before, they stayed until somebody removed them.
  * The node marks its routes in `main` with the protocol number 82, as it does in table 52. A stop deletes
    only routes with this number. A route of somebody else on the same interface stays, also with the same
    destination and another metric. A route with the same destination and metric as one that the node needs
    is replaced, as before.
  * **Before you upgrade:** version 0.74 and older set no number in `main`. If such a version crashed, the
    first start of this one can log a warning for each route that is left. If one command removes only that
    route, the warning has it. Use it only before the node starts, or while it is stopped. The node starts
    all the same.
  * The `ip` program of BusyBox does not show the number. With it, old routes in `main` stay as before.
  * If a crashed node used an exit node on such a kernel, the host stays off the network, and the next node
    cannot reach its control server. The start now logs an error that says so. It names the routes, with
    a command for each one where that is safe.
  * `ts_host_net::check_old_exit_routes` is new. It does this check.
* **linux:** If IPv6 comes up late on the TUN interface after a crash, and the IPv6 policy rules cannot be
  set, the node now tries again also when it has no IPv6 route itself. It does so if IPv6 routes of the crashed
  node are left on the interface, or if the node cannot tell. The error says why the rules are missing. It no
  longer says which way the IPv6 traffic goes, because that is not known then.
<!-- /changelog.d -->

## [0.74.0](https://github.com/GeiserX/tailscale-rs/compare/v0.73.0...v0.74.0) (2026-12-31)


### Before you upgrade

These changes can affect code or a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscale-rs/blob/v0.74.0/UPGRADING.md#0740) has all the details.

- `Config` has the new fields `tailnet`, `program` and `cert_dir`. Code that names all fields of `Config` no longer compiles. Add `..Default::default()` there.
- A program that sets `auto_update_apply` must also set `ProgramInfo::can_update` in `Config::program`. Otherwise control no longer hears that the node allows updates. Set it only if your program can update itself.
- If your program gets TLS certificates, set `Config::cert_dir` to a folder that stays. Without it, each new start that needs a certificate still orders a new one. Let's Encrypt gives 5 per 7 days for the same names. `tsnet::Server` sets the folder itself. The C library, the Python `Device` and Elixir have no option for it yet. Private keys of old names stay in the folder.
- The node now tells the control server more about itself, for example its exit node and whether it refuses incoming connections. On Linux it reports the device model and whether the host runs a desktop. Go's client sends the same facts.
- On Linux, a registration or logout now runs `loginctl` for at most 100 ms. If the firmware looks like a virtual machine of Azure or an old one of Google, it also asks the metadata server of the cloud at `169.254.169.254`.
- On Linux, with the firewall rules of the node, its UDP port is now reachable from `100.64.0.0/10` outside the tunnel. Before, these rules refused a peer that has such an address from its provider.

### Features

* **control:** let a program say which tailnet its node may join ([b345fe7](https://github.com/GeiserX/tailscale-rs/commit/b345fe7f8f775afe576f872e7d457a7611cff452))
* **control:** report to control that a node blocks incoming connections ([6fb42ae](https://github.com/GeiserX/tailscale-rs/commit/6fb42aed619f6377a190e7eb077cdc0c5ce31c9d))
* **control:** show the admin what kind of host a node runs on ([3ef108e](https://github.com/GeiserX/tailscale-rs/commit/3ef108edd3ea29b695892055bf0ed7269d16ad39))
* **control:** tell control what the program can do and how it runs ([083949b](https://github.com/GeiserX/tailscale-rs/commit/083949bca6f8f7d9e5fcbe73fac7b5c2f3f43fcf))
* **control:** tell control when the host refuses the network settings of the node ([d892e51](https://github.com/GeiserX/tailscale-rs/commit/d892e51cfeb3df79c786f4185928a0eaf1d1cd1d))
* **control:** tell control which exit node the node uses ([056a455](https://github.com/GeiserX/tailscale-rs/commit/056a45536100bc4d6ad66908fe580d3864d600bb))
* **tls:** keep certificates and the ACME account key on disk ([6bdc70f](https://github.com/GeiserX/tailscale-rs/commit/6bdc70ff82ffc3b58d2d2f5fb18264657c003d10))


### Bug Fixes

* **acme:** use the account key that Go stored, and never replace another one ([7d7bdd5](https://github.com/GeiserX/tailscale-rs/commit/7d7bdd55c7edf69c725993f62cd447feb5ad8990))
* **control,runtime:** skip auto:any exit-node placeholder and drop stale cached resolutions ([57243e3](https://github.com/GeiserX/tailscale-rs/commit/57243e3de25e3a66b60076dd7b8d030b59623352))
* **control:** drain loginctl stdout within budget and keep vendor release IDs ([a27d9d5](https://github.com/GeiserX/tailscale-rs/commit/a27d9d5dd04dda4e1e22358c235c9c0605abdac9))
* **control:** keep a rate limit on the nonce at the end of an order ([fb89ae2](https://github.com/GeiserX/tailscale-rs/commit/fb89ae2be07b3c7024ac9e526f6246bb74d602df))
* **linux:** do not take an iptables that hangs for a missing one ([529f6e8](https://github.com/GeiserX/tailscale-rs/commit/529f6e854407053d7f0ce73e45532ee7f6e7c035))
* **linux:** let peers with a CGNAT address reach the UDP port of the node ([ba34b81](https://github.com/GeiserX/tailscale-rs/commit/ba34b81aa63ba201fe2563c48db02ad6af71cdbd))
* **runtime:** keep reported exit-node ID when host refuses a new selection ([e7c231f](https://github.com/GeiserX/tailscale-rs/commit/e7c231f750f00ecd623567afee2d402c3892caef))
* **runtime:** send control the right exit node ID after a repeated choice ([59a85da](https://github.com/GeiserX/tailscale-rs/commit/59a85da81820ce38a9c01631d4e1c8e5d90186a3))
* **runtime:** take the certificate names from the restored network map ([ead2736](https://github.com/GeiserX/tailscale-rs/commit/ead2736e8bf8b4413769461a33aeefca1cc89933))
* **tls:** order a new certificate if the stored one ends before it begins ([8fc9f46](https://github.com/GeiserX/tailscale-rs/commit/8fc9f465677f07ad372862a8f6bd0f664278a059))
* **tls:** use the certificate folder in a node that is started ([952a81b](https://github.com/GeiserX/tailscale-rs/commit/952a81bf302b00e2eb766d44048990c1600d2e99))

<!-- changelog.d -->
### Change details

* **acme:** If the CA limits the request for a new nonce at the end of the ten minutes of an order, the
  error is now `CertError::RateLimited` with the wait. Before, the error was the last server error,
  without the wait, and the next call could ask the CA up to about ten seconds too early.
* **tls:** After a restart, the certificate names of the network map that the node restores from
  `Config::netmap_cache_dir` count before control answers, as in Go. Before, `Device::listen_tls`,
  `Device::get_certificate` and `Device::cert_pair` failed with `CertError::NoNetmap` until control sent
  the first map. A map of another node key, or of an expired one, does not count. Until control answers,
  only a certificate that is stored in `Config::cert_dir` is given out. Without one the error is still
  `NoNetmap`, and no order starts. A renewal that is due starts with the first map of control.
  `Device::cert_domains` stays empty until then.
* **tls:** With the new `Config::cert_dir`, a node keeps its TLS certificates and its ACME account key on
  disk, so a restart no longer orders a new certificate. Let's Encrypt gives 5 certificates per 7 days for
  the same names. `tsnet::Server` uses `certs` in its state directory, as Go does, and
  the account key that Go wrote there. The default for `Config` is still memory only, and the first order
  then writes a warning.
* **tls:** A node now uses one ACME account for all its orders. Before, each order made a new account, also
  each renewal.
* **control:** The node tells control which exit node it uses, and each change of it.
* **control:** The admin console now shows more of the host, as for Go's client: the model of a Linux
  device, whether it runs a desktop, and the variant of its processor that the program was built for. It
  also knows Synology, QNAP, TrueNAS, Unraid, OpenWrt and other systems by name and version, the version
  of Windows, Windows Server, and Azure.
* **control:** `Config::program` says what the program is that runs the node: how it is packaged,
  whether it can update itself, and whether it keeps the state of the node encrypted. The default is a
  program that embeds the library, as before.
  With `auto_update_apply`, a node now tells control that it allows updates only if
  `ProgramInfo::can_update` is set too, because the library has no updater. A node with a TUN device no
  longer calls itself a userspace node.
* **control:** The admin console now shows that a node with `block_incoming` refuses incoming connections.
* **linux:** If one of `iptables` and `ip6tables` is missing and the other one does not answer in time,
  the node now chooses iptables, as Go does. Before, it chose nftables, as on a host without iptables.
* **linux:** With the host firewall rules of the node, its UDP port is now reachable from `100.64.0.0/10`
  outside the tunnel, as in a normal start of Go. Before, these rules refused a peer that has such an
  address from its provider. A ChromeOS VM was refused too, on a host that drops incoming traffic by
  default. The rules for all other ports are the same as before.
* **control:** Control now hears when the host refuses the node's routes or addresses, and when a
  distribution upgrade turned off the apt source of Tailscale. The admin console can show both.
* **control:** `Config::tailnet` names the tailnet that the node should join, as in Go's `ipn.Prefs`.
  With `required:` in front, the control server refuses a login to another tailnet.
  `tsnet::Server::tailnet` takes the ID of the tailnet, and `Server::up` returns an error if the node is
  in another one.
<!-- /changelog.d -->

## [0.73.0](https://github.com/GeiserX/tailscale-rs/compare/v0.72.1...v0.73.0) (2026-12-30)


### Before you upgrade

This change can affect a node that works today. [UPGRADING.md](https://github.com/GeiserX/tailscale-rs/blob/v0.73.0/UPGRADING.md#dns-on-linux) says what to do.

- **In TUN mode on Linux without systemd-resolved, the node now changes the DNS settings of the host.** It replaces `/etc/resolv.conf` while it runs, or gives its settings to the program that manages that file, and puts everything back when it stops. To turn this off, set `Config::accept_dns` to `false`. If the node crashes, names do not resolve on that host until it starts again or your program calls `tailscale::clean_up_dns`.

### Features

* **linux:** make MagicDNS work on hosts without systemd-resolved ([d30a68b](https://github.com/GeiserX/tailscale-rs/commit/d30a68bb4b59ed49b70cffd16b487058213d34bf))


### Bug Fixes

* **dns:** keep the resolvers of the host until its own DNS settings are back ([a289caf](https://github.com/GeiserX/tailscale-rs/commit/a289caf9e328fd08d84765497a281c36c6bafbe1))
* **linux:** do not forget our resolv.conf when it cannot be read ([551b711](https://github.com/GeiserX/tailscale-rs/commit/551b7115b0ef56c0b3808a31955456a0d9249a16))
* **linux:** stop without an error when something is mounted over our resolv.conf ([a3f9759](https://github.com/GeiserX/tailscale-rs/commit/a3f9759e0c6a104fe0a8bfa4d65a510e1250b656))
* **linux:** take our resolv.conf away also after a try that failed ([4e10305](https://github.com/GeiserX/tailscale-rs/commit/4e10305183680bd5c311129af534d5de97a5fa9f))

<!-- changelog.d -->
### Change details

* **linux:** In TUN mode, MagicDNS now works with NetworkManager 1.26.0 to 1.26.5 and systemd-resolved.
  These versions overwrite what a node tells systemd-resolved, so the node now gives its settings to
  NetworkManager, as Go's `tailscaled` does. This needs `nmcli`.
* **linux:** In TUN mode, MagicDNS now works on hosts where openresolv manages `/etc/resolv.conf`. The
  node registers its settings there as exclusive, as Go's `tailscaled` does. It passes names outside the
  tailnet on to the DNS servers that openresolv has from others, also after a new DHCP lease.
* **linux:** When another program replaces `/etc/resolv.conf`, for example after a new DHCP lease, a node in
  TUN mode sets it again and passes names outside the tailnet on to the new DNS servers. If a program
  replaces the file ten times in a row, the node leaves it alone and gives a health warning, as Go's
  `tailscaled` does.
* **linux:** In TUN mode, MagicDNS now works on hosts that do not use systemd-resolved, such as most
  containers. The node writes `/etc/resolv.conf` and keeps the file from before in
  `/etc/resolv.pre-tailscale-backup.conf`, as Go's `tailscaled` does. It passes names outside the tailnet
  on to the DNS servers from that file, and puts the file back when it stops. After a crash, the next
  start in TUN mode or a call to `tailscale::clean_up_dns` puts it back.
* **linux:** In TUN mode, MagicDNS now works on hosts where Debian's `resolvconf` manages
  `/etc/resolv.conf`. The node gives its settings to that program, as Go's `tailscaled` does. It passes
  names outside the tailnet on to the DNS servers that the program has from others, also after a new DHCP
  lease. The script that this needs in `/etc/resolvconf/update-libc.d` goes away when the node stops.
* **linux:** With systemd-resolved, the node turns LLMNR, multicast DNS, DNSSEC and DNS over TLS off for
  its own interface, and it empties the DNS cache after a change. Before, MagicDNS names could fail on a
  host that requires DNSSEC or DNS over TLS, and old answers could stay for a while. It sets all of this
  again when systemd-resolved restarts, because versions before 252 do not keep the setting for TLS.
<!-- /changelog.d -->

## [0.72.1](https://github.com/GeiserX/tailscale-rs/compare/v0.72.0...v0.72.1) (2026-12-30)


### Bug Fixes

* **dns:** send DNS for exit-node clients the same way as their other traffic ([fb71834](https://github.com/GeiserX/tailscale-rs/commit/fb718341a861018b531f022cb7ac7b3a77485cf8))
* **netcheck:** measure DERP latency over ICMP when UDP is blocked ([ea5f218](https://github.com/GeiserX/tailscale-rs/commit/ea5f218ac6146c0d5d4cade416b0d863f9744e83))

<!-- changelog.d -->
### Change details

* **netcheck:** If UDP is blocked, a netcheck now also measures the DERP regions with ICMP pings, as Go does,
  next to the measurement over HTTPS. The lower latency counts, so the node can choose another home region.
  * The node sends one IPv4 ping to the first server of each region that has no latency yet. It sends none if
    UDP works, with `only_tcp_443` or with `only_stun`.
  * This needs the right to open a raw socket, which most systems give only to a privileged process. Without
    it, nothing changes.
  * The node now tells the control server whether a ping was answered (`WorkingICMPv4`), as Go does. See
    [UPGRADING.md](UPGRADING.md).
  * `Report::icmpv4` is true if a ping was answered. Before, it was always false.
<!-- /changelog.d -->

## [0.72.0](https://github.com/GeiserX/tailscale-rs/compare/v0.71.1...v0.72.0) (2026-12-29)


### ⚠ BREAKING CHANGES

* **control:** log in with a new node key when a node starts with an expired one, as Go does
* **config:** leave a node offline when its key expires, as Go does

### Features

* **bindings:** let C, Python and Elixir choose the login at key expiry ([e90d7d6](https://github.com/GeiserX/tailscale-rs/commit/e90d7d60565862e968f72c9b7a989deb89fc76e3))
* **config:** leave a node offline when its key expires, as Go does ([d1eebb7](https://github.com/GeiserX/tailscale-rs/commit/d1eebb7b94dc103b239d21070d0e21b93077e898))
* **control:** log in with a new node key when a node starts with an expired one, as Go does ([fe1777b](https://github.com/GeiserX/tailscale-rs/commit/fe1777b5cc04e05653ef89e13547d1ac4fff59cf))
* **device:** start a device with a new login ([00d8088](https://github.com/GeiserX/tailscale-rs/commit/00d8088615be9bc8456d928e055b19a2d0c984df))


### Bug Fixes

* **control:** keep copies of the netmap cache that somebody made ([8c4900a](https://github.com/GeiserX/tailscale-rs/commit/8c4900abdca52f194950bf45356c7a391bb4720f))
* **linux:** give no removal command that can take a route of the node ([413bd25](https://github.com/GeiserX/tailscale-rs/commit/413bd252073d49c370019d6b207f6ccafd8db54e))
* **linux:** keep the firewall while the routes of a crashed run stay ([d7581c4](https://github.com/GeiserX/tailscale-rs/commit/d7581c44b72f9ba4db51dbe31a4356e03d5e4a3b))
* **linux:** keep the IPv6 rules of a crashed run when IPv6 comes up late ([79beb11](https://github.com/GeiserX/tailscale-rs/commit/79beb1110051b4c37dd00e0586c7b51b1a3f2dfa))
* **linux:** keep what a crashed run left when an IPv6 rule cannot be added ([4cc74c8](https://github.com/GeiserX/tailscale-rs/commit/4cc74c8fb3e5f5e405fa11dd772b8ee8c30264b0))
* **linux:** name an IPv6 next hop of an IPv4 route in the removal command ([8abe71b](https://github.com/GeiserX/tailscale-rs/commit/8abe71bf472180aafcde21919f0f9d60341cde72))
* **linux:** start again after a crash on a persistent TUN ([d4c0518](https://github.com/GeiserX/tailscale-rs/commit/d4c0518cb289a0281e4b81a54e41f4cc18d2b1a4))
* **linux:** take out the IPv6 routes of a crashed run at a stop ([ced8426](https://github.com/GeiserX/tailscale-rs/commit/ced84263266dbfea3e701ef21f4895a5713b963b))
* **runtime:** drop a Tailnet Lock refusal that is older than the removal of the lock ([b0f5cbd](https://github.com/GeiserX/tailscale-rs/commit/b0f5cbd78ddcbe159889bab17180b437959d41ee))
* **runtime:** end a wait for a login that nothing can end any more ([ea0a342](https://github.com/GeiserX/tailscale-rs/commit/ea0a342f6588ff0a65b4ff05489ea148014f05b2))
* **runtime:** keep waiting for a login that the program started on an expired node ([334d746](https://github.com/GeiserX/tailscale-rs/commit/334d74608616d861882cf049f302306b5959ad4c))
* **windows:** keep the key file and the netmap cache from other users ([99ca448](https://github.com/GeiserX/tailscale-rs/commit/99ca448db60a9ee16d44e2ffaf89ab715682ba42))

<!-- changelog.d -->
### Change details

* **control:** a node that starts with an expired node key now logs in with a new one, as in Go: with its auth
  key, or at a login URL. It keeps its machine key and its address. Before, it stayed offline with
  `RegistrationError::KeyExpired`. A restart with a valid auth key therefore brings an expired node back.
  `Device::login` now works after a refused first registration. The new error
  `RegistrationError::TailnetLocked` says that Tailnet Lock holds the new key back. See `UPGRADING.md`.
* **config:** `Config::reauth_on_expiry` is now `false` by default, as in Go. A node with an auth key stays
  offline when its node key expires, until the program logs in. Before, it logged in by itself, also after
  an admin had expired the key. Set the option to `true` to keep that. C, Python and Elixir have the
  option now too. See `UPGRADING.md`.
* **linux:** A node on a TUN interface that outlives it starts again after a crash. Before, it found its own
  old routes in route table 52, took them for those of another program and refused to start. Its routes in
  that table now have the protocol number 82. A start takes over the routes that have it and go to the node's
  own interface, and then removes those that it does not need.
  * If table 52 holds any other route, the node still refuses to start. The error now names the route, says
    why it does not count as one of the node, and gives a command that removes only that route. If another
    route has the same destination and metric, no command is sure to do that, so there is none.
  * A crash of 0.71 or older on such an interface leaves routes without the number. Remove them once by hand.
    See [UPGRADING.md](UPGRADING.md).
  * A policy rule of another program at a priority that the node uses now gives a warning.
    A start or stop no longer deletes such a rule if it has another firewall mark than the node's own.
* **device:** `Device::new_with_login` starts a device whose first login makes a new node key, as Go's
  `tailscale up --force-reauth` does. It registers once, so an auth key that works only once is enough, and
  the old key stays in use until control has accepted the new one.
* **runtime:** `Device::wait_until_running` right after `Device::login` no longer returns the expiry or the
  removal from before that login. The device shows `DeviceState::Reauthenticating` while the login is under
  way and until the next network map.
* **windows:** Only the user of the program and Administrators can open the key file and the netmap cache.
  Before, both took their rights from their folder, so in a shared folder other accounts could read the
  node's private keys, or change the cached netmap. Another account without administrator rights can no
  longer use a shared key file. See `UPGRADING.md`.
<!-- /changelog.d -->

## [0.71.1](https://github.com/GeiserX/tailscale-rs/compare/v0.71.0...v0.71.1) (2026-12-29)


### Bug Fixes

* **linux:** do not warn about old firewall rules when the program is missing ([708e15c](https://github.com/GeiserX/tailscale-rs/commit/708e15c85bb8e62b53d1e92d32d7856bab4cdb81))
* **linux:** warn when old firewall rules could not be looked for ([7d35813](https://github.com/GeiserX/tailscale-rs/commit/7d358135a37cfbec200f0d1c4fe7b793f5bb2b89))

<!-- changelog.d -->
### Change details

* **linux:** If a node starts and cannot read a firewall table to look for rules of an earlier node, the log
  now has a warning. Before, only the debug log said so.
<!-- /changelog.d -->

## [0.71.0](https://github.com/GeiserX/tailscale-rs/compare/v0.70.0...v0.71.0) (2026-12-29)


### ⚠ BREAKING CHANGES

* **linux:** ts_host_net::HostRoutes has the new field service_addrs.
* **linux:** ts_host_net::LinuxNetfilter has the new fields udp_port_v4 and udp_port_v6.
* **dataplane:** `ts_dataplane::async_tokio::DataplaneFromOverlay` has a new type, and it drops packets when it is not read. UPGRADING.md has the details.
* **netcheck:** ts_netcheck::ProbeReply and ts_magicsock::NetcheckReply have the new field sent.
* **netcheck:** ts_derp::RegionInfo has the new field avoid. Set it to false where you build the struct.
* **derp:** `ts_derp::RecvEvent` has the new variant `Ping`. Code that calls `recv_event` itself must answer it with `send_pong`.
* **control:** remove the saved network map when the node logs out
* **tls:** refuse handshakes for a name that control has withdrawn
* **acme:** CertError has the new variant RateLimited. It replaces CertError::Acme for an answer of the CA with status 429 or with the problem type rateLimited.
* **tunnel:** accept a handshake cookie only on the way it was asked for
* **device:** StatusNode has the new public fields protocol and last_protocol. Code that builds the struct must set them.
* **device:** the hook of `ts_tunnel::Endpoint::set_session_state_hook` gets a `PeerSessionInfo` instead of a `PeerWireGuardState`.
* **ssh:** ssh::ChannelContext is non_exhaustive. Only the server makes one.
* **ssh:** tell a client why it is refused, and show its welcome
* **ssh:** never map a client to root by a rule for every other user
* **control:** take every map value that Go takes, so one odd value does not end the map
* **ffi:** ts_in6_addr_t in the C header changes from uint16_t[8] in host byte order to uint8_t[16] in network byte order.
* **ffi:** ts_init and ts_init_from_key_file now return NULL when given malformed or non-UTF-8 configuration strings, non-UTF-8 tags, or invalid advertise_routes entries instead of falling back to defaults or skipping bad entries.
* **control-noise:** surface control server handshake error messages
* **tls:** enforce validity, hostname, and extra-certificate checks on pinned certs
* **derp:** fail closed on malformed sha256-raw certificate pin
* **netstack:** ts_netstack_smoltcp_core identifies a socket by the new type SocketId, not by smoltcp's SocketHandle. This changes Request::handle, the responses Connected, Accepted, Bound and Opened, and the request functions.
* **forwarder:** keep one peer from using up the forwarder for the others
* **forwarder:** keep the source port of a client's UDP flow

### Features

* **acme:** tell callers about a rate limit of the CA and wait for its end ([d24cd50](https://github.com/GeiserX/tailscale-rs/commit/d24cd50f16d06c85eea8e2c98f3e7ca4b2377b45))
* **device:** keep the protocol of a peer's last session ([93822e6](https://github.com/GeiserX/tailscale-rs/commit/93822e6e82a51fcae4245bf78c781a60fe8a590c))
* **device:** say whether a peer's session is post-quantum ([0f195ee](https://github.com/GeiserX/tailscale-rs/commit/0f195ee0d09c00225d8caaa1e6c505aea5bffd5f))
* **forwarder:** let a deployer open chosen local 4via6 targets ([e4a075d](https://github.com/GeiserX/tailscale-rs/commit/e4a075d3746caed2ebc8461fcb48be4192f41295))
* **magic-dns:** map 4via6 names to IPv6 addresses ([9dd58b3](https://github.com/GeiserX/tailscale-rs/commit/9dd58b3cbafc0415cf57b670085d04a3fa3fe29c))
* **ssh:** let a shell end by itself, and read Go's settings ([9c78d8c](https://github.com/GeiserX/tailscale-rs/commit/9c78d8cef0038dcd4c7021723cccc5aa99987c6e))
* **ssh:** let in clients that never try the method "none" ([9fde58d](https://github.com/GeiserX/tailscale-rs/commit/9fde58d52f6060bccff23ed6fca03ef0a106153e))
* **ssh:** tell a client why it is refused, and show its welcome ([32bb6c4](https://github.com/GeiserX/tailscale-rs/commit/32bb6c453e5bdbdd1367ccaa98d6ec23817e8b42))
* **taildrop:** accept chunked uploads without Content-Length ([eda162a](https://github.com/GeiserX/tailscale-rs/commit/eda162ade6c195520ab4f2d485c34bbf2c357bf3))
* **tls:** verify against system root certificates before baked-in roots ([204ff02](https://github.com/GeiserX/tailscale-rs/commit/204ff021c1306c291e83f926f806f16ce030c008))


### Bug Fixes

* **acme:** check every name of a certificate order ([0cb1d51](https://github.com/GeiserX/tailscale-rs/commit/0cb1d5135bd7814eb8519c0a60db76c555d95c1c))
* **acme:** count the wait of a refused nonce against the time of the order ([5b67a59](https://github.com/GeiserX/tailscale-rs/commit/5b67a59a7994d029fe3e9ec100482441dc255a2c))
* **acme:** do not give up on an order because of refused nonces ([639fe73](https://github.com/GeiserX/tailscale-rs/commit/639fe73705a4846ce74202897dcc09987d3c5539))
* **acme:** do not give up on an order because of server errors ([b64010c](https://github.com/GeiserX/tailscale-rs/commit/b64010c5ab18d70a5d370ffadb00dffae43c6443))
* **acme:** do not let a rate limit come back after it is over ([061b891](https://github.com/GeiserX/tailscale-rs/commit/061b891c27ad7c28f9e37d6c51824feb0a806477))
* **acme:** do not lose an order to a refused nonce or a busy CA ([afe9ab9](https://github.com/GeiserX/tailscale-rs/commit/afe9ab97542214f1f3e30902d08c8a1aa87080ca))
* **acme:** give a refused nonce its usual tries in an old order ([fbb4458](https://github.com/GeiserX/tailscale-rs/commit/fbb4458504dc4ce83617cb0a003fb56029290951))
* **acme:** give DNS records time to spread before the CA looks ([3c875fa](https://github.com/GeiserX/tailscale-rs/commit/3c875fa5d4aa161b3c2b694a7037ae15141d7093))
* **acme:** make the timer of the DNS wait when the future runs ([9b4fa17](https://github.com/GeiserX/tailscale-rs/commit/9b4fa17fd3fa77d8ff6ab22635e1b618cf6530ed))
* **acme:** order a wildcard certificate the way the CA validates it ([a4dd101](https://github.com/GeiserX/tailscale-rs/commit/a4dd1017a4aec6dce04895bbe1e7e73ab1194467))
* **acme:** retry a failed renewal on time after the clock was set back ([846083b](https://github.com/GeiserX/tailscale-rs/commit/846083b9573ff8cfe37ec4a21b08784f1fa7a70b))
* **acme:** send a plain GET with a refused nonce only six times ([d57f7ef](https://github.com/GeiserX/tailscale-rs/commit/d57f7efa0bfc1036dee8a518b21b472f380a824e))
* **axum:** park listener on netstack shutdown and back off on accept errors ([68c4b13](https://github.com/GeiserX/tailscale-rs/commit/68c4b13350816929d5e0192d333c2ad2c601b6f5))
* **checks:** look at metric names in raw strings too ([59ce09a](https://github.com/GeiserX/tailscale-rs/commit/59ce09a287d0b02d4d4c561903b1f1e40a47c79d))
* **control-noise:** surface control server handshake error messages ([6feeec0](https://github.com/GeiserX/tailscale-rs/commit/6feeec04fc496d689694c29edc475791f4f23393))
* **control:** apply a negative capability version from a peer patch ([76ff4ee](https://github.com/GeiserX/tailscale-rs/commit/76ff4eeb3fb9751b60a90e022344ebe455de05a8))
* **control:** apply the size limit to repaired map text ([665f129](https://github.com/GeiserX/tailscale-rs/commit/665f129b027fe7db79d3ee8d7bb2d15cac023c1d))
* **control:** bound control connection establishment and Noise handshake time ([0cb16c2](https://github.com/GeiserX/tailscale-rs/commit/0cb16c205adb2322caee16a430ceb001cb80249a))
* **control:** bound the health messages that a node keeps from control ([64754cf](https://github.com/GeiserX/tailscale-rs/commit/64754cff00dbace0905efefbb17556cfb06a3cf0))
* **control:** keep the same display messages in the cached map ([d53a018](https://github.com/GeiserX/tailscale-rs/commit/d53a0187e38ed6c12141be2dea34127a215e0a78))
* **control:** omit rcgen default CommonName from ACME CSRs ([6680334](https://github.com/GeiserX/tailscale-rs/commit/6680334fed6d378c1ec554b131835f3d8bdc59ec))
* **control:** open only browser URLs that belong to the control server ([12289be](https://github.com/GeiserX/tailscale-rs/commit/12289be96d6761965228d6a8d04d997beba9886d))
* **control:** raise early Noise payload limit to 10 MiB ([038bea7](https://github.com/GeiserX/tailscale-rs/commit/038bea7ce9091b68a9ed21854d5ead1342b9f649))
* **control:** raise the map size limits to Go's, so a very large tailnet gets its map ([391fad1](https://github.com/GeiserX/tailscale-rs/commit/391fad1e530768c0eda0b9ed5eb819c6d6f72b1f))
* **control:** remove the saved network map when the node logs out ([3c80a20](https://github.com/GeiserX/tailscale-rs/commit/3c80a20662dce2ac0e2425c99e9ebb4126dde195))
* **control:** replace a peer's capability version when a full row sends a negative one ([15925ce](https://github.com/GeiserX/tailscale-rs/commit/15925ce7decd53de93dc7296fc3087a04a70164e))
* **control:** take every map value that Go takes, so one odd value does not end the map ([c2123bc](https://github.com/GeiserX/tailscale-rs/commit/c2123bc31f8ccc1128a694af3069c18d2c73cfe1))
* **dataplane:** cap peerapi-only source tracking per peer ([bd91bb1](https://github.com/GeiserX/tailscale-rs/commit/bd91bb1339888d544fa78576659f33be52fd6772))
* **dataplane:** drop later IP fragments from unsigned peerapi-only peers ([874999c](https://github.com/GeiserX/tailscale-rs/commit/874999c7357017f3fb4350ca9b1ea72fff7d53c7))
* **dataplane:** drop outbound multicast, link-local and malformed packets ([419d6d8](https://github.com/GeiserX/tailscale-rs/commit/419d6d8af0b781a703c6ef545bcf9c100e44ab4d))
* **dataplane:** drop unfragmented inbound IPv4 proto 255 and short IGMP ([0ac07ac](https://github.com/GeiserX/tailscale-rs/commit/0ac07ac15eafad86e1a57853a3633a60a11e07f0))
* **dataplane:** keep a limit on the memory of packets that wait in the node ([541e165](https://github.com/GeiserX/tailscale-rs/commit/541e165e5b28d28c38cfe74ecb40ffcd2c6f9d6b))
* **dataplane:** key jailed peer flow tracking by peer ([1ace690](https://github.com/GeiserX/tailscale-rs/commit/1ace690a7a45c3b554a80dfc32fb30c8819b70d5))
* **derp:** align frame header ceiling with Go's 1 MiB receive limit ([2fcedd6](https://github.com/GeiserX/tailscale-rs/commit/2fcedd64f862f40342eae853767ad530a394a3e0))
* **derp:** answer every discovery ping that comes over a relay ([12f940f](https://github.com/GeiserX/tailscale-rs/commit/12f940f6c7e8070f7668611dfe4af0bf78ddc4ab))
* **derp:** answer every ping of the relay, also after a stuck write ([65a8598](https://github.com/GeiserX/tailscale-rs/commit/65a8598b68f1ba928979b88c4040552eb2eb60c2))
* **derp:** choose a home relay even when every latency check fails ([a8e168d](https://github.com/GeiserX/tailscale-rs/commit/a8e168df8ba463202d16b279124c51bcdde856c3))
* **derp:** close an idle region 60 s after the last queued frame, also behind a stuck write ([1215d37](https://github.com/GeiserX/tailscale-rs/commit/1215d371b981e73200656cfdfc23d7ee040dfa62))
* **derp:** drop a relay measurement when the network went down meanwhile ([3a731a4](https://github.com/GeiserX/tailscale-rs/commit/3a731a4132ce164e94c5dbb521f5cacc07e8bb93))
* **derp:** drop the oldest waiting answer when the queue is full, as in Go ([d92d4d2](https://github.com/GeiserX/tailscale-rs/commit/d92d4d24cab4e2b7dd3783deb3b42cdfa9ef624d))
* **derp:** fail closed on malformed sha256-raw certificate pin ([783c8d2](https://github.com/GeiserX/tailscale-rs/commit/783c8d2c18e5bebeedb1daa93fe455c97d516e0c))
* **derp:** go on to the other servers when one fails after TLS ([7be2489](https://github.com/GeiserX/tailscale-rs/commit/7be248958360226888cc35faadb56c840ad8b76b))
* **derp:** keep reading from a relay while a write to it is stuck ([a8ca78f](https://github.com/GeiserX/tailscale-rs/commit/a8ca78f8f9083241ee34a54170571352ffcbd34d))
* **derp:** keep the only waiting answer of a peer when the queue is full ([b8945d5](https://github.com/GeiserX/tailscale-rs/commit/b8945d5829c76b5dee16088a5a98b8855f638590))
* **derp:** measure the relays again when a relay fails or the network returns ([89adce2](https://github.com/GeiserX/tailscale-rs/commit/89adce2e3465cb35203d81a389068504509770b0))
* **derp:** race remaining region servers when TLS fails or stalls ([95a0da1](https://github.com/GeiserX/tailscale-rs/commit/95a0da10b576c2e42dd406d90603d903b1aadbdc))
* **derp:** send HostName as TLS SNI and verify against CertName ([ee03efc](https://github.com/GeiserX/tailscale-rs/commit/ee03efc8f81a76468f2c7bc1beebfe22f2b56b63))
* **dns:** ask an IPv6 server on the local network past an exit node ([565c47c](https://github.com/GeiserX/tailscale-rs/commit/565c47c3540e3b798b0ca8139d4eea05391398d3))
* **dns:** ask DNS-over-HTTPS servers over HTTP/2, which Quad9 and CIRA require ([3049508](https://github.com/GeiserX/tailscale-rs/commit/30495085eb9f039dfdb1b18fedf90b5d81baca9a))
* **dns:** check the network again before a DNS retry over TCP ([06b52e2](https://github.com/GeiserX/tailscale-rs/commit/06b52e2a985cd2b2b410df88caf23fba7a6b9734))
* **dns:** count a cancelled query as a use of its connection ([925ea61](https://github.com/GeiserX/tailscale-rs/commit/925ea61026113d53370783904e0d63b835bfcbf1))
* **dns:** tell every DNS-over-HTTPS query when the network changes ([b714f39](https://github.com/GeiserX/tailscale-rs/commit/b714f3975385a12030455d6bcaf712aacf8b452a))
* **ffi:** fail closed on invalid config strings and auth token in ts_init ([13a2cda](https://github.com/GeiserX/tailscale-rs/commit/13a2cda8fd7b968d25f4c53028a97489fbd732e8))
* **ffi:** store ts_in6_addr_t as network-order octets ([193e517](https://github.com/GeiserX/tailscale-rs/commit/193e51773f1df71c44ae4f840e45df5f8b4420b3))
* **ffi:** tell a leftover network map from a failed logout ([db0b9e1](https://github.com/GeiserX/tailscale-rs/commit/db0b9e17b69125585fb717b2c4b704336f260d22))
* **filter:** write a refused rule so that it is refused again ([218d4df](https://github.com/GeiserX/tailscale-rs/commit/218d4df6fc817f001a0bde3bfb5efa5c2f109b71))
* **forwarder:** charge a reopened port to the peer that reopens it ([fbd4c68](https://github.com/GeiserX/tailscale-rs/commit/fbd4c689371b3fe2be6dd204567c878296fdcb29))
* **forwarder:** count all addresses of a peer as one in the flow budget ([cd6a96d](https://github.com/GeiserX/tailscale-rs/commit/cd6a96d2ecfe560e6f9d0d5fec038d4b2e022042))
* **forwarder:** count an on-demand port until its listener has stopped ([3d95494](https://github.com/GeiserX/tailscale-rs/commit/3d95494760e83228921b2178b85252d9230d19ea))
* **forwarder:** do not count a SYN as delivered to a stopped netstack ([ba4cf36](https://github.com/GeiserX/tailscale-rs/commit/ba4cf3671d286cba4fd5eb96abf02dfe47df55a4))
* **forwarder:** give the 4via6 gauge a name that Prometheus accepts ([a3b876c](https://github.com/GeiserX/tailscale-rs/commit/a3b876c561fdd88d49faf22e37ac0dd7df270cc2))
* **forwarder:** keep one peer from using up the forwarder for the others ([00a1061](https://github.com/GeiserX/tailscale-rs/commit/00a1061c12e1f175a96350861f55cc3684bb4af2))
* **forwarder:** keep the source port of a client's UDP flow ([86b36cc](https://github.com/GeiserX/tailscale-rs/commit/86b36ccc30b7988d55b9ff6a5c489664686317a0))
* **forwarder:** know the sender of each packet that the dataplane lets in ([01fb8fa](https://github.com/GeiserX/tailscale-rs/commit/01fb8fa1b0275ad7c8f7e16838e08c695b790433))
* **forwarder:** limit the ports that peers can open on demand again ([3f01dbd](https://github.com/GeiserX/tailscale-rs/commit/3f01dbd988e8a17ad4d96e6e1bb21f8ab34967a8))
* **forwarder:** limit the sockets of a forwarder that sets no limits itself ([2af43a7](https://github.com/GeiserX/tailscale-rs/commit/2af43a7d110cb6482d6cb52bf543d656be73c287))
* **health:** do not show a Tailnet Lock warning again after a logout ([141eb84](https://github.com/GeiserX/tailscale-rs/commit/141eb845c641db780e7076ebd654bb45b3206d04))
* **health:** tell the user when Tailnet Lock keeps the node out ([29d592e](https://github.com/GeiserX/tailscale-rs/commit/29d592e4f834cfe24bb926675d908dc8020988e4))
* **host-net:** clean the nftables store also when iptables hangs ([b7b9361](https://github.com/GeiserX/tailscale-rs/commit/b7b936143267bcc3d58592aed24298f2662fcda8))
* **host-net:** repeat the firewall clean-up when a program hangs in it ([ee6fd0e](https://github.com/GeiserX/tailscale-rs/commit/ee6fd0ef730f92af362c2058a346cd3faaa1635d))
* **http-util:** refuse an HTTP/2 window that is too large ([9cdd9f4](https://github.com/GeiserX/tailscale-rs/commit/9cdd9f46b4f1e4c7282c7fc9d700aea55f3e91ed))
* **linux:** bring DNS back with the routes after a port change ([6961b0e](https://github.com/GeiserX/tailscale-rs/commit/6961b0e5b07999e121c025027649ec4a4139dc79))
* **linux:** clean up old firewall rules for each address family ([7057524](https://github.com/GeiserX/tailscale-rs/commit/705752485b852b5433d5ce71dcc76385c40d10e2))
* **linux:** do not count on a policy rule after a delete without an answer ([2f553ca](https://github.com/GeiserX/tailscale-rs/commit/2f553cac5f86b53f7eddfed04042070a17481787))
* **linux:** do not forget an exception that its route may not have replaced ([9b9f924](https://github.com/GeiserX/tailscale-rs/commit/9b9f924c17be6daacf53ce84aaa9aa72dd484ed9))
* **linux:** do not take a change for undone when its program was stopped ([5052c10](https://github.com/GeiserX/tailscale-rs/commit/5052c109a8fc655e4893ba692273274ba98f8795))
* **linux:** do not take an ip6tables that hangs for a host without IPv6 rules ([798e567](https://github.com/GeiserX/tailscale-rs/commit/798e5675758f4b5726db9302a06b63797a19ab9d))
* **linux:** do not trust a route that came back too late ([ce52272](https://github.com/GeiserX/tailscale-rs/commit/ce522727412236fd15427d7394045ca38e6d9137))
* **linux:** find old rules by what nft and iptables show of them ([6a86a09](https://github.com/GeiserX/tailscale-rs/commit/6a86a09ef72618ea4df0bcd1e8396c2789b0d0a9))
* **linux:** keep a readable filter table when the node writes with iptables ([2c17b22](https://github.com/GeiserX/tailscale-rs/commit/2c17b2231f4ff8701558be34bc902691a996099b))
* **linux:** keep a route that an exception may not have replaced ([be3db3a](https://github.com/GeiserX/tailscale-rs/commit/be3db3af49e34386690b8d63443b693322991af5))
* **linux:** keep a time limit on all of a change after a program hung ([0562a94](https://github.com/GeiserX/tailscale-rs/commit/0562a941f7da3c2ebd5acb9a096bed92027ffca9))
* **linux:** keep the filter rules if only another table is unreadable ([677c555](https://github.com/GeiserX/tailscale-rs/commit/677c55532c693b402d7307d0069091dadb7ced32))
* **linux:** keep the IPv6 rules of an earlier process until the host answers ([64994e4](https://github.com/GeiserX/tailscale-rs/commit/64994e400fdda092dbe02a88f369c3db558355ae))
* **linux:** keep the network namespace claimed until the DNS settings are out ([d5c4a20](https://github.com/GeiserX/tailscale-rs/commit/d5c4a20d057cea9192332edaf19c582881f14742))
* **linux:** keep the node's IPv6 address while the new one is refused ([81627d3](https://github.com/GeiserX/tailscale-rs/commit/81627d3a662130ab1458d8c2b981f542cefa65ca))
* **linux:** keep the operator's addresses on a persistent TUN ([69a436d](https://github.com/GeiserX/tailscale-rs/commit/69a436df179e100cc368ae459a664b61ba346b61))
* **linux:** keep the spoofing guard and the chains of other programs in a firewall takeover ([7eb6f86](https://github.com/GeiserX/tailscale-rs/commit/7eb6f867a2603c9b1b7e2e1b02adb3d99eae4a22))
* **linux:** keep the spoofing guard when a first firewall apply fails ([85a25c8](https://github.com/GeiserX/tailscale-rs/commit/85a25c825545f7934526db55cd3bf7ffd1503083))
* **linux:** keep watching the policy rules after a netlink error ([cddf4e3](https://github.com/GeiserX/tailscale-rs/commit/cddf4e3dd3f105d8291a766543e3d532633f48e4))
* **linux:** let nft take over hooks that iptables cannot list ([36dfd8e](https://github.com/GeiserX/tailscale-rs/commit/36dfd8e2ab20675488c59fa1ef6cab5b3adef5af))
* **linux:** let the IPv6 port in when IPv6 is off on the TUN alone ([c650fae](https://github.com/GeiserX/tailscale-rs/commit/c650fae3fe4a408b433d1d8de40ba80af858587e))
* **linux:** let the UDP port of WireGuard through the host firewall ([9ceec23](https://github.com/GeiserX/tailscale-rs/commit/9ceec23fd39bbc4c863ffb522ce24332c8f6cbb2))
* **linux:** log a failed route update once, not at each try ([d15df43](https://github.com/GeiserX/tailscale-rs/commit/d15df43af640ab13fca4919c481fb4535f8fc279))
* **linux:** log a LAN route in doubt once ([82b0e19](https://github.com/GeiserX/tailscale-rs/commit/82b0e192a402855e82928a891be170e204e904bd))
* **linux:** name the open UDP port when a stop leaves firewall rules ([b8ce220](https://github.com/GeiserX/tailscale-rs/commit/b8ce220ea32626327c79e1d6ca53e5993ba31f28))
* **linux:** put a route over an exception in one step ([5212de4](https://github.com/GeiserX/tailscale-rs/commit/5212de4dcd4f1f7c58ab42d33a5d4aafb1d2dd71))
* **linux:** put a time limit on the programs that change the host ([7373934](https://github.com/GeiserX/tailscale-rs/commit/737393405696bd6851daf465aaea71b64588448a))
* **linux:** put policy rules back that another program deletes ([ee1ed08](https://github.com/GeiserX/tailscale-rs/commit/ee1ed083c7c3385b089a4cdd2312812d5c8d068b))
* **linux:** remove old nft rules of a family that gets no new ones ([2236f84](https://github.com/GeiserX/tailscale-rs/commit/2236f8481df166d21c161a41f1ef3fb1b674e1a9))
* **linux:** say that exit routes are unchecked, not that they are gone ([9581b28](https://github.com/GeiserX/tailscale-rs/commit/9581b28533f8a7f55d0ef0a619b6c8710dab6084))
* **linux:** take a policy rule out that went in too late ([32f86c6](https://github.com/GeiserX/tailscale-rs/commit/32f86c6d02213a670358c5c285f794329a19de1c))
* **linux:** take over hooks only in tables that get new ones ([ff896fb](https://github.com/GeiserX/tailscale-rs/commit/ff896fbfbddbf1bc817e71a94660b58ffcf0bbf8))
* **linux:** try a LAN route again while nobody knows whether it is in ([2e855c1](https://github.com/GeiserX/tailscale-rs/commit/2e855c1b51094cb484decfa24102025f40910ebd))
* **linux:** try again when a late exception cannot go ([4d371fa](https://github.com/GeiserX/tailscale-rs/commit/4d371fa732380f2b34175cf83ea63676e2419cf4))
* **linux:** try again when the IPv6 policy rules cannot go in ([d418061](https://github.com/GeiserX/tailscale-rs/commit/d418061f61795dee5e9e0a7f6faccf0fc3de773d))
* **linux:** turn on src_valid_mark also after a partly failed firewall apply ([4a61ef8](https://github.com/GeiserX/tailscale-rs/commit/4a61ef8015d4fcbe0a59b3286185ac343b6fe61e))
* **linux:** watch the policy rules from before they go in ([6676d8d](https://github.com/GeiserX/tailscale-rs/commit/6676d8d54e809c7ecc8640573fa0ebe20f0e1e85))
* **linux:** write a firewall table again after its program was stopped ([54de427](https://github.com/GeiserX/tailscale-rs/commit/54de42775045d713fcd882c918b85256d2920b63))
* **magic-dns:** answer forward A and AAAA for magicdns.localhost-tailscale-daemon ([599bf91](https://github.com/GeiserX/tailscale-rs/commit/599bf912ded230dcb177fa5115c82c924d83325a))
* **magic-dns:** keep custom search domains out of the local MagicDNS zone ([19b71da](https://github.com/GeiserX/tailscale-rs/commit/19b71da6672faed99679cdfd9c6e843115c712be))
* **magicsock:** keep a relay that answered after a failing send began ([2a0afc9](https://github.com/GeiserX/tailscale-rs/commit/2a0afc99ac4e1ec2198de1f1233853691b4b9912))
* **magicsock:** stop reading the socket while its packets are not taken ([22fd4d6](https://github.com/GeiserX/tailscale-rs/commit/22fd4d6f29a122caff49b7e058a7946266619a1c))
* **netcheck:** do not count a wait for the socket as DERP latency ([dc5de24](https://github.com/GeiserX/tailscale-rs/commit/dc5de2464c42a7552f04cfdb5d58167c2463be1f))
* **netcheck:** do not measure DERP regions to avoid when UDP is blocked ([1d9bef5](https://github.com/GeiserX/tailscale-rs/commit/1d9bef58ea1cabd8619f1011d743495f3dbfb892))
* **netcheck:** measure the first DERP server that accepts TCP, as Go does ([5ab92d7](https://github.com/GeiserX/tailscale-rs/commit/5ab92d78d9edcc653f46b279e3be9872ca2ee15b))
* **netns:** race resolved TCP addresses with Happy Eyeballs staggering ([ee3555f](https://github.com/GeiserX/tailscale-rs/commit/ee3555f16a778c7a5ae2f9a0b7275ab3ca038ffd))
* **netstack:** keep a stream of an ended connection off the next one ([c19476c](https://github.com/GeiserX/tailscale-rs/commit/c19476c105a4b5bc7425b266fa78cd29ec743bd3))
* **peerapi:** abort open requests when an address leaves and returns ([d971e8c](https://github.com/GeiserX/tailscale-rs/commit/d971e8ca36764ae3970cec0df60e8650a2447740))
* **peerapi:** count chunk framing as activity in an upload ([6a8751f](https://github.com/GeiserX/tailscale-rs/commit/6a8751f51eeed7e2746b8506286d96747b25df83))
* **peerapi:** end a refusal that the peer does not read ([7de676c](https://github.com/GeiserX/tailscale-rs/commit/7de676c01bf6c87a6d6c1c07edd2c21107ac42a5))
* **peerapi:** end moved-address uploads quietly and test send cutoffs ([0a6c8ea](https://github.com/GeiserX/tailscale-rs/commit/0a6c8ea3e04ba00b7b4f960ca91c88e7822fb296))
* **peerapi:** give each node its own part of the request slots, and close stalled uploads ([538bd3e](https://github.com/GeiserX/tailscale-rs/commit/538bd3ed243b2c85dad2d71148f6f751024b901a))
* **peerapi:** send browser protection headers on browser-like replies ([0d6a4b1](https://github.com/GeiserX/tailscale-rs/commit/0d6a4b129c9b34567c8c3fc36d216f1f855cc0a4))
* **portmapper:** check a port again before its UPnP rule is deleted ([6f74eee](https://github.com/GeiserX/tailscale-rs/commit/6f74eeeee0af9eac7c111f7c89af535d4d35a13d))
* **portmapper:** go on with the UPnP clean-up after a port that cannot be checked ([fc95aca](https://github.com/GeiserX/tailscale-rs/commit/fc95aca635708ee4403b2765060009d356814bf8))
* **portmapper:** keep time for the other ports when one UPnP check gets no answer ([5249569](https://github.com/GeiserX/tailscale-rs/commit/5249569ea86c519934e2d07cc9e36296a05d8ab1))
* **portmapper:** leave UPnP rules without a protocol on the router ([111687e](https://github.com/GeiserX/tailscale-rs/commit/111687e852e369d7bcea3bf52a27a0f966bedac0))
* **portmapper:** read the UPnP table after a requested port that cannot be checked ([79240e4](https://github.com/GeiserX/tailscale-rs/commit/79240e46159d1b9799a7d14843b2152144242df6))
* **portmapper:** read the whole table before a lost UPnP mapping is forgotten ([4bc2975](https://github.com/GeiserX/tailscale-rs/commit/4bc2975594f579350e5dfcfd5f16fe717baf5388))
* **runtime:** apply 30s timeout to Serve TLS handshake and HTTP head read ([85f80e5](https://github.com/GeiserX/tailscale-rs/commit/85f80e5cb76f7892b6c495ba518ec7943d0eb483))
* **runtime:** keep only the latest disco key news of each peer ([d1d9d93](https://github.com/GeiserX/tailscale-rs/commit/d1d9d93649aece66edc3dd2865735b72e8839b9f))
* **runtime:** keep socket delivery independent of TUN writes ([ae2b2a3](https://github.com/GeiserX/tailscale-rs/commit/ae2b2a386c91b002b3e31c78ee34b68128e45c89))
* **runtime:** keep the last protocol of a node key that moved to another peer ([7bef4ee](https://github.com/GeiserX/tailscale-rs/commit/7bef4ee83da5dcbe7fa8ab1f42e2c07113a76a38))
* **runtime:** preserve disco key rotations when coalescing advertisements ([634f268](https://github.com/GeiserX/tailscale-rs/commit/634f26830176ba4ade6acaebf3f21ec701931375))
* **runtime:** report a stopped data plane at once, also while packets wait ([f0355bf](https://github.com/GeiserX/tailscale-rs/commit/f0355bf9c78aee065b2a03f165e31e54c4694517))
* **ssh:** accept a recorder's answer that ends exactly at the limit ([38925ba](https://github.com/GeiserX/tailscale-rs/commit/38925ba72458e70d2f5559f71e5eb5ba816cf39e))
* **ssh:** end a revoked session as soon as its shell has exited ([e99e9a4](https://github.com/GeiserX/tailscale-rs/commit/e99e9a412f371090ab9d7da61cfa33027358fea8))
* **ssh:** end a session on time while the account database is slow ([52edeac](https://github.com/GeiserX/tailscale-rs/commit/52edeac86604d8624da8549b77b87363d32ffafb))
* **ssh:** end a session whose local account was deleted or replaced ([8b0ffc1](https://github.com/GeiserX/tailscale-rs/commit/8b0ffc1bc72dc529a7247dbf4cfe7965baafb689))
* **ssh:** end a shell with its client when the daemon ignores hangups ([19cfa07](https://github.com/GeiserX/tailscale-rs/commit/19cfa07c6e0211b9343f08d8349b303c687a21b7))
* **ssh:** end the shells of closed channels when access is revoked ([1bbf23a](https://github.com/GeiserX/tailscale-rs/commit/1bbf23a1de05782c659167d17251de72e4e66b75))
* **ssh:** enter the home with the rights of the user ([7820124](https://github.com/GeiserX/tailscale-rs/commit/782012441363d85660ad3e922f01d130e309581e))
* **ssh:** keep a quiet session open for longer than 10 minutes ([0423607](https://github.com/GeiserX/tailscale-rs/commit/04236074496fda421cc57f961099cb2858f13d36))
* **ssh:** keep one peer from holding up the logins of all others ([46c3ce5](https://github.com/GeiserX/tailscale-rs/commit/46c3ce541b5641f0b3c1fe2e4d660c2c1927e356))
* **ssh:** keep places for logged-in connections when many peers do not log in ([0529db7](https://github.com/GeiserX/tailscale-rs/commit/0529db78d3ca2c9dd833014cdaa9770119cedbc7))
* **ssh:** keep the limits of a session until its shell has ended ([85a6de4](https://github.com/GeiserX/tailscale-rs/commit/85a6de4ab48a0330425f8e796e3a22a035aea50f))
* **ssh:** never map a client to root by a rule for every other user ([dd39708](https://github.com/GeiserX/tailscale-rs/commit/dd397083b3f18b1f0f720bac4d9b9f08065005bc))
* **ssh:** notice at once that an HTTP/1.1 recorder has gone ([fdee569](https://github.com/GeiserX/tailscale-rs/commit/fdee5698738755a54f3e1eacbad185439a9edb9e))
* **ssh:** read a very long duration without an overflow ([94922b7](https://github.com/GeiserX/tailscale-rs/commit/94922b7352c6b7a20cc2d6bef4d8c0b7b1599017))
* **ssh:** run each shell as the account that the login was judged for ([e94b82f](https://github.com/GeiserX/tailscale-rs/commit/e94b82f0561a2035d32c52e90b1fa0ff9a28c660))
* **ssh:** start a macOS login shell without root's groups ([468d6eb](https://github.com/GeiserX/tailscale-rs/commit/468d6eb245ff27d85258161ea8286f4019875bd2))
* **ssh:** start no shell that could become root again ([65a1b23](https://github.com/GeiserX/tailscale-rs/commit/65a1b230b4d94a1b2f227df886966f182a041fb7))
* **ssh:** start no shell with the groups of another account ([19b135e](https://github.com/GeiserX/tailscale-rs/commit/19b135e420ffde6330e8c80b56747c1ad785cb38))
* **taildrop:** check for a replaced receive folder directly before publishing ([77f324d](https://github.com/GeiserX/tailscale-rs/commit/77f324d5d019aac3f665cc453b6fc0daf24885c2))
* **taildrop:** compare the file identity on Windows too ([184f3df](https://github.com/GeiserX/tailscale-rs/commit/184f3dfa92e948f202fbcb7ab7cb3e3cc8f43d03))
* **taildrop:** compare the file itself before dropping a repeated upload ([0b314cc](https://github.com/GeiserX/tailscale-rs/commit/0b314cc982ec75b2ffbd447e3bb2762c6b0cc73d))
* **taildrop:** create and recreate the receive folder with mode 0700 ([abe346d](https://github.com/GeiserX/tailscale-rs/commit/abe346dc4d5e340e5a2bf96fae627b8367f316f0))
* **taildrop:** deduplicate repeated incoming files by size and SHA-256 ([219817c](https://github.com/GeiserX/tailscale-rs/commit/219817c4c0d324964ffe34bcff03b5c93ab8d54f))
* **taildrop:** fail an upload whose receive folder was replaced meanwhile ([746d5a8](https://github.com/GeiserX/tailscale-rs/commit/746d5a80ee837e58908892cc078f5cbd433e308e))
* **taildrop:** keep a repeated file when the first copy is taken meanwhile ([b7b8209](https://github.com/GeiserX/tailscale-rs/commit/b7b82090aeba03b27aa19229e6479394b30370af))
* **taildrop:** keep one writer per file when the receive folder is replaced ([78a10b6](https://github.com/GeiserX/tailscale-rs/commit/78a10b6ef305bb4830a64ce7a6ef98623fb153d4))
* **taildrop:** refuse symlinks atomically on Windows and run tests in CI ([4d82d20](https://github.com/GeiserX/tailscale-rs/commit/4d82d20210b5cf1bfb4169a78dcb6362ed18f875))
* **tls:** enforce validity, hostname, and extra-certificate checks on pinned certs ([8247126](https://github.com/GeiserX/tailscale-rs/commit/8247126a49421df922787072b4450fae47882a3e))
* **tls:** refuse a certificate date that is not made of digits ([ee48f30](https://github.com/GeiserX/tailscale-rs/commit/ee48f30f8d1e29120b320b62ccbb185d3fe9aeb5))
* **tls:** refuse a certificate date with a day that the month does not have ([9b22d71](https://github.com/GeiserX/tailscale-rs/commit/9b22d719b454461ee9145acb058d2f0c7d96d15e))
* **tls:** refuse handshakes for a name that control has withdrawn ([85e56eb](https://github.com/GeiserX/tailscale-rs/commit/85e56eb062d33b5eb88fa37984412ed60ef7d38e))
* **tls:** wake the renewal loop at a handshake without a certificate ([6a94cd9](https://github.com/GeiserX/tailscale-rs/commit/6a94cd9a671b7089723fe18d3d738d3712fe9670))
* **tls:** withdraw the certificate names at a logout ([0ac7cc4](https://github.com/GeiserX/tailscale-rs/commit/0ac7cc4f95c0b9aad36a7c0756533e23a79ebdbb))
* **tls:** withdraw the certificate names before a logout waits ([f85e372](https://github.com/GeiserX/tailscale-rs/commit/f85e3724d86c7ad8b43b29f6e508d83a326db9aa))
* **tunnel:** accept a handshake cookie only on the way it was asked for ([6822f3f](https://github.com/GeiserX/tailscale-rs/commit/6822f3f262d4086cad214331f6766f3559cf583a))
* **tunnel:** count only handshakes with a valid mac1 as load ([76b68fe](https://github.com/GeiserX/tailscale-rs/commit/76b68fedd05b5b5cbf627aad9944d97738da0d25))
* **tunnel:** keep full packets within the interface MTU ([19b3a39](https://github.com/GeiserX/tailscale-rs/commit/19b3a39882cfc58a18caebb2956629a6f86ef724))
* **tunnel:** limit the handshakes of each source while under load ([2a6d6bf](https://github.com/GeiserX/tailscale-rs/commit/2a6d6bfbba6052f938fd7e3ee90c9045e883e473))
* **tunnel:** stop a WireGuard handshake whose shared secret is zero ([3aca0f4](https://github.com/GeiserX/tailscale-rs/commit/3aca0f4dc9643ab0c39a1c979f086df0ef0120b0))


### Performance Improvements

* **tunnel:** keep the start of a burst while the handshake runs ([f4bb983](https://github.com/GeiserX/tailscale-rs/commit/f4bb983439a8cd9a337e8855b00a65b6831bd9a2))

<!-- changelog.d -->
### Change details

* **acme:** After a failed certificate renewal, a system clock that is set back no longer delays the
  next try. `CertClock` has the new method `monotonic`, with a default.
* **control:** ACME certificate requests no longer carry rcgen's default `CommonName`
  (`"rcgen self signed cert"`), which caused Let's Encrypt to reject the finalize step. The subject
  is now left empty so the SAN extension carries the requested domain.
* **acme:** The node publishes all DNS records of a certificate order, waits 30 seconds, and only then
  asks the CA to look at them, as Go does. Before, the CA could look too early and refuse the order.
  `PublishTxt` has the new method `settle` for this wait, with a default. Names that the CA has already
  validated are not validated again.
* **acme:** **Breaking:** `CertError` has the new variant `RateLimited`, with the time that the CA asks
  to wait. After such an answer the node does not order a certificate for that domain again until the
  time is over. A call that needs a new certificate gets the same error at once, with the time that is
  left.
* **acme:** One refused nonce or one server error of the CA no longer ends the whole certificate
  order. The node sends the request again and waits in between as Go does. It sends a request up to six
  times, and more often for up to ten minutes from the start of the order. It finalizes an order only
  when the CA reports it as ready.
* **acme:** A wildcard certificate (`*.host.tailnet.ts.net`, which needs the `dns-subdomain-resolve`
  capability) could not be issued, because its challenge record was published under a name that the CA
  does not look at. The certificate now also covers the name without `*.`, as in Go.
* **axum:** `axum::Listener::accept` no longer spins at full CPU when the netstack shuts down; it
  parks cleanly on `InternalChannelClosed` and backs off for 1 s on transient accept errors.
* **control:** Add an end-to-end time limit to control-server connection establishment (10 s
  without a dial plan, or 5 s past the longest dial-plan candidate clamped to 5-60 s, using Go's
  `ts2021.Client.dial` formula) and bound standalone `/key` fetches to 30 s. The connect limit
  covers DNS, TCP, TLS, the HTTP/1.1 upgrade, the Noise handshake, the optional early payload, and
  HTTP/2 setup, never the live connection afterward. A timeout returns the existing transient
  network error so reconnect backoff continues.
* **dataplane:** Key jailed peer UDP and SCTP reply tracking by peer as well as flow tuple so a
  reply allowed for one jailed peer does not open the way for another.
* **dataplane:** Drop later IPv4 and IPv6 fragments from peers outside tailnet lock instead of
  passing them ahead of the filter; jailed peers and ordinary peers keep fragmented traffic.
* **dataplane:** Cap PeerAPI source tracking per peer in the dataplane and drop packets from
  unrecorded addresses past the cap instead of marking every address restricted, so one peer with
  many addresses cannot restrict other peers.
* **dataplane:** Drop outbound multicast, non-allowlisted link-local (still allowing plain IPv4
  `169.254.169.254`), and malformed packets before flow tracking and routing, and count drops in
  `tstun_out_to_wg_drop_filter`.
* **dataplane:** Drop inbound unfragmented IPv4 protocol 255 and short IGMP packets before the
  ACL, matching Go's packet decoder.
* **derp:** A relayed packet close to 64 KiB no longer drops the DERP connection. Outgoing packets
  over 64 KiB are logged and skipped on the transport send path instead of ending the session.
* **derp:** Run DERP writes on a dedicated per-connection writer task with a 120-second write
  timeout, keeping unsent data packets and outbound disco frames in the existing drop-oldest queues
  across stalls and reconnects, and surface server `Ping` frames as `ts_derp::RecvEvent::Ping` so a
  stalled write can no longer block the 120-second read deadline, rebind handling, or shutdown.
  Callers using `ts_derp::Client::recv_event` directly must now handle `RecvEvent::Ping(payload)`
  and reply via `ts_derp::Client::send_pong(payload)`.
* **derp:** Re-measure DERP latency after `Device::rebind`, when the network comes back up, on DERP
  receive/dial errors (coalesced), and during periodic active-peer STUN sweeps (merging concurrent
  measurement requests, skipping measurements while the network is down, and probing the active home
  region up to four times before early-stop); ignore DERP latency jitter when deciding whether
  `NetInfo` changed; and pick a non-sticky fallback home region when all latency probes fail.
* **health:** Surface Tailnet Lock lockout (`tailnet-lock`, including unsigned self keys) and
  in-memory Tailnet Lock storage (`no-tailnet-lock-state-dir`) in `HealthTracker`.
* **control:** Clear the on-disk netmap cache after control confirms a logout, returning the new
  `ts_control::LogoutError::CacheClearFailed` variant if the cached file cannot be removed so a
  second logout can finish cleanup (the C function `ts_logout` returns -2 for it) and a logged-out account's netmap cannot be replayed into the
  next login on the same profile directory.
* **control:** Validate every browser URL from control (display-message actions, `PopBrowserURL`,
  and login URLs) against the control server's rules, failing or rejecting login on a refused login
  URL; refuse userinfo on all of them and also refuse odd scheme slashes and percent-encoding in
  the host on display-message action URLs.
* **netcheck:** Breaking. A node without UDP no longer measures a DERP region that control marks with
  the old `Avoid` flag, so such a region no longer becomes its home that way. The captive portal
  check does not use the servers of the region either. `ts_derp::RegionInfo` has the new field
  `avoid`.
* **derp:** If a DERP server of a region is slow or fails while the node connects, the node tries the next
  one. It starts the next one at once after a failure, or after 3 seconds
  (`ts_derp::dial::TLS_FALLBACK_DELAY`), and the earlier attempts keep running. The first server that
  completes the connection up to its server key is used, and the others are closed. So a region works as
  long as one of its servers does, within the 10 seconds that a connection attempt has.
  `ts_derp::dial::dial_region_tls` does the same for TLS only.
* **dns:** In TUN mode, with an exit node in use and LAN access on, a DNS server with an IPv6 address on
  the local network is asked, as one with an IPv4 address already was. Before, that needed
  `enable_ipv6`, and names that only this server knows got SERVFAIL.
* **dns:** A retry over TCP to a DNS server on the local network, past an exit node, now checks first
  that the server is still in a subnet of one of the host's interfaces. Before, a host that had just
  changed to another network could send the question there.
* **dns:** DNS over HTTPS uses HTTP/2 with servers that offer it. Quad9 (`9.9.9.9`) and CIRA Canadian
  Shield refuse HTTP/1.1. A tailnet with one of them as its global nameserver, and no exit node in use,
  got SERVFAIL for every public name. Servers without HTTP/2 still get HTTP/1.1.
* **dns:** Queries to the same HTTP/2 server share a connection. It closes after 10 seconds without a
  query. If it turns out to be dead, the query goes out once more on a new one. With the
  `network-monitor` feature and `Config::network_monitor`, which are both off by default, it also
  closes when the node moves to another network.
* **dns:** DNS over HTTPS needs TLS 1.3, as in Go. A custom `https://` nameserver that has only TLS 1.2
  is no longer asked.
* **dns:** A warning in the log says when the plain DNS of a public provider answered because its DNS
  over HTTPS did not answer in time. It comes at most once in 10 minutes for each provider.
* **http-util:** `ts_http_util::http2` has the new function `connect_with`, which takes the new struct
  `Settings`: keep-alive, windows and the longest header block. `Http2` has the new method `is_closed`.
* **ffi:** **BREAKING:** `ts_init` and `ts_init_from_key_file` now fail and return `NULL` instead
  of falling back to defaults or dropping entries when `control_server_url` is malformed, when
  `advertise_routes` contains an unparseable CIDR, or when `control_server_url`, `hostname`,
  `client_name`, `exit_node`, `auth_token`, or any entry of `tags` or `advertise_routes` is not
  valid UTF-8. `NULL` and `""` for `control_server_url` still select the default control server.
* **ffi:** **BREAKING:** `ts_in6_addr_t` now stores `uint8_t[16]` in network byte order instead of
  `uint16_t[8]` in host byte order, matching `ts_in_addr_t` and POSIX `struct in6_addr` so
  `inet_ntop` and `inet_pton` work directly without byte-swapping. Update C callers that accessed
  `ts_in6_addr_t` as host-order `uint16_t` segments.
* **forwarder:** A forwarded UDP flow leaves this host from the source port that the client uses, if that
  port is free, as in Go. Before, it was always a random port. `RealDialer::dial_udp` gets that port as a
  third argument: pass it on, or ignore it if your dialer picks its own.
* **forwarder:** The environment variable `TS_4VIA6_ALLOW_LOCAL` works as in Go. It lists IPv4 ranges,
  prefixes or addresses that a 4via6 route may reach although they are loopback, link-local or otherwise
  refused. It does not apply to traffic that goes through `exit_proxy`.
* **forwarder:** One peer can no longer use up the forwarder for the others. The caps of 512 TCP
  connections and 512 UDP flows per port are gone. All forwarded flows now share a budget of memory and OS
  sockets, and a single peer gets at most two thirds of it, less while others are busy. All addresses
  of a peer count together, also those of the subnets it routes. If you use `ts_forwarder` directly, call
  `Forwarder::set_peer_lookup` for that, otherwise each address counts as a peer. The same share
  holds for the 1024 ports that can be open on demand. The budget has room for 3072 TCP connections, 1.5
  GiB with the default buffers, and grows with the size of the buffers. The new `Config::forward_memory`
  of `tailscale` and `ts_control` changes it. Exhaustive literals of either struct need
  `forward_memory: None`.
* **control:** The live network map, from which a node reports its health, holds at most 256 health
  problems and 256 display messages from control, and at most 4096 bytes of each text. Go has no limit.
* **linux:** When the host cannot check the routes of the exit node again, router health says that they
  could not be checked and that traffic may go around the exit node. Before, it said that traffic goes
  around it, also when the routes were still there.
* **linux:** With firewall management off, a node no longer empties `ts-*` chains that another program
  made. It removes only the ones that it knows to be its own: their rules carry its comment, or its hook
  is the only rule that jumps to them. Chains that a crash left in nodivert mode have no comment, so
  they stay. Remove them by hand, or start the node once with firewall management on.
* **linux:** When a node changes from iptables (the nf_tables variant) to native nftables, the rule that
  drops spoofed tailnet addresses has no gap. The new rules replace the old ones of a table in one
  transaction. If it fails, the old ones stay.
* **linux:** If only a part of the firewall rules can go in when a node starts, that part now stays until
  the next try completes it, as long as the routes went in. Before, the node took it out again, together with the rule that drops spoofed
  tailnet addresses, while its routes were already in use.
* **linux:** When `ip6tables` hangs, or another program keeps its lock while the node starts, the node
  now reports it and tries again. Before, it took the host for one without an IPv6 firewall, and its
  IPv6 rules stayed out until a restart.
* **linux:** A node with a TUN device puts its policy routing rules back when another program deletes
  them, as systemd-networkd does when it restarts. Before, tailnet and exit node traffic could go around
  the tunnel until the node restarted.
* **linux:** IPv6 can come up on the TUN interface while its policy rules cannot go in. The node now says
  so and tries again, also without an exit node.
* **linux:** A program that hangs while the node sets routes, addresses, firewall rules or DNS is
  stopped after a time limit, and the node tries again later. If the first routes of a node cannot go in,
  its start fails. Before, such a program stopped the node's handling of routes and DNS for good. While
  these programs run, other work of the node goes on, except on a runtime with a single thread.
* **linux:** Programs are now taken only from absolute directories in `PATH`, as in Go.
* **linux:** After one of these programs hung, it has 5 seconds for all that is left of the same change.
  So a change of many routes ends soon. The other programs go on. If the node cannot clean up when it
  stops, it says in the log what stays on the host.
* **linux:** A program that was stopped can have made its change all the same. The node now checks or
  repeats such a change instead of taking it for undone.
* **linux:** The node sees over netlink when another program deletes its policy routing rules. If that
  connection fails, the node now opens it again and checks its rules. Before, it wrote one warning and
  never looked again. Until the connection is back, the node checks its rules at least every 10 seconds
  or so. A deleted rule can be missing for that long, and tailnet and exit node traffic can go around the
  tunnel in that time. Go goes on reading after an error too, but it does not restore a rule whose
  deletion it missed.
* **linux:** On a TUN interface that outlives the node, IPv4 addresses outside the Tailscale ranges stay
  when the node starts. The ones of its Tailscale Services stay too. Before, the node removed them all.
  Every other address in the Tailscale ranges still goes, whoever put it there. The node cannot tell it
  from one that an earlier node left.
* **linux:** With `NetfilterMode::On`, the firewall of the host lets in the UDP port of WireGuard, and
  follows it when it changes. Before, a host that drops incoming traffic by default stopped direct
  connections that a peer started, and more traffic went through DERP. A firewall that drops the packet
  in an nftables chain of its own still does, so it needs a rule for the port itself. As in Go, this rule
  comes before the other rules of the `INPUT` chain, so a later rule there cannot drop these packets. To
  decide the order yourself, use `NetfilterMode::NoDivert`. The node then fills its chains but adds no
  jumps and no connection mark rules, so add the jumps to `ts-input`, `ts-forward` and `ts-postrouting`
  that you need.
* **runtime:** MagicDNS maps hyphenated 4via6 names (`<ipv4-with-hyphens>-via-<site-id>`, bare or
  with a label under `.ts.net` or `.tailscale.net`) to `fd7a:115c:a1e0:b1a::/64` IPv6 addresses for
  `AAAA` and `ANY` queries, and returns `NODATA` for `A` queries, matching Go tailscaled.
* **runtime:** MagicDNS treats only this node's own tailnet suffix as a local zone, not every
  control-pushed search domain. Names under custom search domains now go to split-DNS routes or
  default resolvers instead of returning NXDOMAIN. An exact control route for the MagicDNS suffix
  replaces the local zone, while local zones take precedence over longer routes below them,
  matching Go tailscaled.
* **runtime:** MagicDNS answers forward `A` (`100.100.100.100`) and `AAAA` (`fd7a:115c:a1e0::53`)
  queries for `magicdns.localhost-tailscale-daemon`, matching Go tailscaled.
* **control:** A node takes a network map of up to 256 MiB on the wire and 1 GiB decompressed, the limits
  of Go. Before, the limits were 16 MiB and 64 MiB, and a node in a very large tailnet got no map.
* **control:** A node decodes a network map as Go does, field by field. Before, one escaped character
  (`\u0026` for `&`), one unknown name, one `null` or one number out of range in any field made the node
  refuse the whole map, and every later map had the same value. A value that Go cannot decode still ends
  the poll, but for one case: an array in place of an object can be accepted. An endpoint with an IPv6
  zone, which Go keeps, is left out.
* **filter:** A packet filter now allows nothing, as in Go, if one of its rules has a `SrcBits` list that
  is not empty or a `Bits` value that is not `null` in `DstPorts`. An invalid string in `SrcIPs` is
  still left out alone.
* **control:** Text in the types of `ts_control_serde`, `ts_packetfilter_serde`, `ts_nodecapability` and
  `ts_peercapability` is `Cow<str>` and no longer `&str`, because `&str` cannot hold a decoded escape.
  Write `"name".into()` where you build one of these types. Read a `NodeCap`, `StableNodeId`,
  `ServiceName` or `ServiceActionType` by reference: they are no longer `Copy`.
  * `ServiceProto` and `DnsResolverAddr` have a new variant `Other` with the text as sent.
    `ServiceProto` has a lifetime.
  * `FilterRule` has a new variant `Refused`.
  * `PacketFilterRules::named` is private. Read the chunks with `PacketFilterRules::chunks()`, which
    gives none while the filter is refused.
  * `RegisterResponse::node_key_signature` holds the bytes and not their base64 text.
  * `ts_control_serde::util` no longer has `deserialize_base64_string`, `deserialize_string_option` and
    `null_values_dropped`.

  See `UPGRADING.md`.
* **netcheck:** Breaking. The latency of a DERP region no longer includes the time that a probe waits
  for a new socket. Before, a measurement during a rebind could give a home region that is not the
  fastest. `ts_netcheck::ProbeReply` and `ts_magicsock::NetcheckReply` have the new field `sent`.
* **netstack:** Data or a close that was meant for a connection that had already ended could reach an
  unrelated connection of the same node. This is fixed. `ts_netstack_smoltcp_core` now identifies a socket
  by the new type `SocketId`, not by smoltcp's `SocketHandle`. Change the type where you store the handle of
  a response or send it with a command. `TcpStream` and the other socket types work as before.
* **peerapi:** Concurrent PeerAPI requests are now capped per node by stable node ID within a
  shared global limit, connections from unknown sources are closed immediately on accept, header
  reads time out if they stall, and Taildrop uploads use an idle timeout instead of a fixed total
  cutoff so active or pausing uploads finish cleanly while stalled connections release their slots.
* **peerapi:** Browser-like PeerAPI requests now receive `Content-Security-Policy`,
  `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff` response headers.
* **peerapi:** Per-address ownership generations are tracked on live owners across view updates so
  PeerAPI aborts open requests even when an address moves to another peer and returns between
  observed views.
* **taildrop:** Incoming `PUT /v0/put/<name>` uploads now accept `Transfer-Encoding: chunked`
  without `Content-Length`, deduplicate identical waiting files by size and SHA-256 instead of
  creating numbered copies, create and recreate the receive directory with mode `0700` on Unix
  without altering existing directories, and refuse final-component reparse points atomically on
  Windows while still allowing a symlink at the receive root.
* **dataplane (breaking):** The memory for packets that a node has received and not yet handled now has a
  limit. While it is reached, the node does not read on from the socket or the relay. If one application
  does not take its packets, the node drops only the packets for that one, and the other traffic goes on.
  The queue to an overlay transport has a new type. UPGRADING.md has what to change.
* **magicsock:** When a send through a peer relay fails late and the relay has answered in the
  meantime, the path stays in use. Before, the old error moved the peer to DERP until the relay
  answered again.
* **runtime:** Serve now closes a connection that does not finish its TLS handshake in 30 seconds, as
  Funnel does. A `Proxy` or `Path` target also closes one that does not send its HTTP request head in
  30 seconds.
* **ssh:** A peer may have at most 8 SSH connections that have not logged in, and more are closed at once.
  Before, a single peer could keep all other users from logging in. All peers together may have at most
  32, which is half of the 64 connections that a server takes. Connections that have logged in do not
  count. All addresses of a node count as one peer, and so do all sources that are no node. A server
  with its own `TailnetServer` has to keep the sender of `set_login_deadline` until the login. If it
  does not, all connections of a peer count.
* **ssh:** The limit of 4 held checks for each peer also counts all addresses of a node together.
* **ssh:** A client that is refused now reads why, with the text of Go. russh cannot send a banner once it
  knows the user, so the text goes out by keyboard-interactive, and a client without that method sees no
  reason. The message of an accept action is shown on the standard error of the first session.
  In `SshAccept`, `message` replaces `recording_refusal_message`. It is always the action's own message.
  Read the refusal text of a recording from `on_recording_failure`. A `ChannelHandler` that runs as the
  local user can set `NEEDS_LOCAL_USER`, so a login without that account is refused with a reason.
  `ShellHandler` does.
* **ssh:** A client that never asks for the method "none" can log in. A password or a public key of any
  value gets the same decision of the policy as "none" does, as in Go. A username that ends in
  `+password` makes the server ask for a password after "none", for clients that cannot handle a login
  without one.
* **ssh:** A login shell whose client leaves is hung up and no longer killed, as in Go, so it can clean up,
  and `nohup` works. A session that must end (its access is revoked, its time is up, or its recording
  failed) is hung up first. It is over once its shell has exited, and what
  still runs in its process group is killed after 5 seconds. A `ChannelHandler` can tell the two apart with
  its new method `terminate`. Once a shell has exited, a process that it left behind keeps the session
  open for at most 30 seconds.
* **ssh:** A shell that runs on after its client has left still ends when the policy's `sessionDuration`
  is over, or when its recording fails under a policy that then ends the session. In Go, neither ends
  a shell once its connection has ended. An end that comes while the last output of an exited shell is still
  read now also reaches the processes that the shell left in its process group.
* **ssh:** A login shell starts with no blocked signal and with the default actions of `SIGHUP`, `SIGINT`,
  `SIGQUIT`, `SIGTERM` and `SIGPIPE`, whatever the daemon was started with. Under a daemon that ignored the hangup, for example one started with `nohup`, a
  shell ran on after its client had left.
* **ssh:** `TS_SSH_LOGIN_GRACE_TIME`, `TS_SSH_IDLE_TIMEOUT`, `TS_SSH_DISABLE_PTY`,
  `TS_SSH_IO_DRAIN_TIMEOUT` and `TS_SSH_HUP_ESCALATION` work as in Go.
* **ssh:** An SSH server no longer closes a connection that was quiet for 10 minutes, as in Go. That limit
  was the default `inactivity_timeout` of `russh`, so this value now counts as not set, and any other
  value still counts. For a limit of 10 minutes, set `TS_SSH_IDLE_TIMEOUT=10m`.
* **ssh:** A policy change that takes away a client's access now also ends the shells of channels that
  the client closed before, for as long as its connection is open, as in Go. Such a shell counts as one
  of the 16 sessions of the connection until it has ended.
* **ssh:** A session recorder that speaks HTTP/1.1 and hangs up, or ends its answer, is now noticed at
  once, as in Go. Before, the server noticed it only at the next output of the session.
* **ssh:** A login shell started by a root daemon on macOS now has only the groups of its own user. It
  kept root's groups before. On every platform the groups are now read before the process forks, and
  the shell does not start if a step fails or if the final user or group is wrong.
* **ssh:** A login shell enters its user's home with the rights of that user. Before, the daemon entered
  it as root, so a shell could start in a directory that only root may enter. A home that is missing or
  closed to the user no longer keeps the shell from starting: it starts in `/`, as in Go.
* **ssh:** Before a shell starts, the daemon also checks that the real user and group are the session's
  and that the old ones cannot be taken back, as in Go.
* **ssh:** A policy rule for every user but root (`autogroup:nonroot`) no longer lets a client log in as
  the superuser, or as a user that this host does not have. The next rule is tried instead, as in Go.
  `SshPolicy::evaluate`, `evaluate_at_unix` and `evaluate_with_end_at_unix` now take an
  `SshRequestedUser` in place of the username. Set its `may_run_as_itself` only if the name is a local
  account that is not the superuser's. `Device::authorize_ssh` and the SSH servers look this up
  themselves, `serve_ssh_tui` included.
* **ssh:** On a change of the policy, and before each new session, a shell server checks that the local
  account of a client is still the one of the login. If it was deleted, or has another name, user ID or
  primary group ID, the client's sessions end, as in Go. Before, only a rule that maps to `"="` looked
  at the account again. A login shell runs as the account that the login found. If the
  name is no longer that account when the shell starts, or the account database does not answer, the shell
  does not start. Shells that are already running go on. The groups are read at each start of a shell,
  while Go keeps those of the login. So `ssh::ChannelContext` is `#[non_exhaustive]`, and only the server makes one.
* **ssh:** The SSH server waits at most 10 seconds for the local account database. After
  that, a login is refused, and a client that is in keeps the answer of its login. A change of the
  policy, or the end of a rule, no longer waits for the account database at all, and a rule ends at its
  exact time.
* **derp:** `TlsValidationConfig` has a new `InvalidPin` variant for unreadable `sha256-raw:` pins
  so they fail closed instead of falling back to public-PKI hostname validation. Add an arm for
  `TlsValidationConfig::InvalidPin` where you match all variants.
* **tls:** Pinned certificates (`ts_tls_util::connect_pinned`) now enforce `notBefore`/`notAfter`
  validity dates, verify a matching DNS SAN when dialed by hostname, and reject unexpected extra
  certificates (ignoring DERP metadata certificates). Ensure self-signed DERP certificates carry a
  matching SAN and valid dates.
* **tls:** Control and DERP TLS dials now check the operating system certificate store first (loaded
  once off the async worker pool), then `TS_RS_EXTRA_CA_PEM`, then the bundled root certificates.
* **derp:** TLS handshakes now send `HostName` as the ClientHello SNI while validating the presented
  certificate against `CertName`.
* **netns:** Resolved TCP addresses are now raced with IPv6-first interleaving and a 300 ms Happy
  Eyeballs stagger (with immediate launch on fast failure), so an unresponsive address does not
  block control or DERP dials.
* **control:** Early Noise payloads up to 10 MiB are now accepted and stream-discarded.
* **control-noise:** `ts_control_noise::Error` has a new `ServerError(String)` variant carrying the
  server's cleartext handshake refusal message (up to 4096 bytes). Add an arm for
  `Error::ServerError` where you match all variants. In `ts_control`, the refusal text is logged
  escaped and truncated and mapped to `InternalErrorKind::NoiseHandshake`.
* **tls:** **Breaking:** A TLS listener refuses handshakes for a name that control has withdrawn from the
  node, as in Go, and a certificate that arrives after that is not stored. `CertCache::resolver_for`
  takes the issuer that knows the names of the node. A logout withdraws every name.
* **portmapper:** The UPnP clean-up no longer deletes a rule that the router lists without a readable
  protocol, because it can be the TCP rule of another program.
* **portmapper:** Clean-up on a router with `WANIPConnection:2` checks a port again directly before it
  deletes the rule. If the port is not of this node any more, the rule stays and the table is read again. A
  port that cannot be checked does not stop the clean-up of the others,
  and it does not use up their time.
* **portmapper:** On a router with `WANIPConnection:2`, clean-up after a lost answer stopped at the
  first rule that it deleted. A second rule of this node at a port that the router chose stayed there,
  without an end if the lease was permanent. Clean-up now reads the whole table and deletes each rule
  that is exactly of this node.
* **tunnel:** A WireGuard handshake stops if one of its X25519 key exchanges gives zero. A public key of
  small order does that, and then the shared secret is not secret. wireguard-go makes the same check.
* **tunnel:** Up to 128 packets for each peer now wait while its handshake runs. Before, only the last 32
  did, so the start of a burst was lost. The packets that wait for all peers together use at most about
  16 MiB, plus the newest packet of each peer.
* **tunnel:** The padding of a packet no longer goes past the MTU of the overlay interface. With an MTU
  that is not a multiple of 16, for example 1420, a full packet became up to 15 bytes too large for the
  path. If you use `ts_tunnel::Endpoint` directly, set the MTU with the new `Endpoint::set_mtu`.
* **tunnel:** A handshake initiation counts as load only if its `mac1` is valid. A node asks for cookies when
  many such initiations wait at the same time, or when they take up much of its time. Otherwise a peer
  connects at its first try.
* **tunnel (breaking):** The cookie that a node under load gives to a peer is now good only on the way that
  the peer asked for it: one UDP address, one session of a peer relay, or one DERP region. Before, it was
  good on every way to the node. A peer that changes its way gets a new cookie. The node also sends the
  cookie back on that same way. Before, it used its own best way to the peer, so a peer that did not
  receive there could not connect while the load lasted. `Endpoint::recv_from` and the interfaces that
  lead to it take the way of a datagram, and return cookies apart from the other packets. UPGRADING.md
  has the list.
* **magicsock:** With IPv6 on, an IPv4 address that is written as an IPv6 address (`::ffff:a.b.c.d`) now has to
  pass the same checks as the plain IPv4 address before the node sends to it as a peer relay or as an
  endpoint of a peer.
* **tunnel:** A node under load now also limits how many handshake messages it takes from each source, as
  wireguard-go does. A source is an IPv4 address, an IPv6 /64, one session of a peer relay, or one peer in
  a DERP region. So one source does not use up the limit of a peer that comes another way. The node also
  asks for a cookie before it processes a handshake response. An earlier version of this library cannot
  use a cookie that it gets for a response, so a handshake with a peer on an earlier version can have to
  wait until the load ends.
* **device:** `PeerState` on the IPN bus has the new field `protocol`: `SessionProtocol::WireGuardV1`, or
  `WireGuardV1PqHybridV1` if the handshake of the session was a hybrid post-quantum one. It is what the
  two nodes negotiated, and `None` without a session. The C, Python and Elixir bindings have it as
  `"wg-v1"` or `"wg-v1-ts-pqh-v1"`, the names Go uses.
* **tunnel:** The hook of `Endpoint::set_session_state_hook` gets a `PeerSessionInfo`, with the state, the
  node key and whether the session is hybrid, instead of a `PeerWireGuardState`.
* **device:** `StatusNode` has the new fields `protocol` and `last_protocol`: the protocol of the current
  WireGuard session with a peer, and of the last one, which stays after the session ends. `last_protocol`
  belongs to the node key: it is forgotten when no peer in the network map has that key any more. The
  bindings and the LocalAPI status (`Protocol`, `LastProtocol`) have them too.
<!-- /changelog.d -->

## [0.70.0](https://github.com/GeiserX/tailscale-rs/compare/v0.69.0...v0.70.0) (2026-12-24)

### Security

Update if your node serves the PeerAPI, or if your program uses `whois` to decide what a peer may do.

* **`whois` names a peer only if no other peer could send from the address.** For a moment after a change of accepted routes or of the exit node, `whois` could name one peer while another one sent from its address. The identity headers of Serve and the SSH policy use the same lookup. The node now also drops packets that a peer sends from a loopback address, because `whois` knows the connections of Serve to a local backend by such an address.
  * Limit: if the backend of Serve is not on a loopback address, the exit node in use or a subnet router can still send from the address that `whois` knows. For a connection that your own tailnet listener accepted, pass port 0.
* **The PeerAPI ends the connections of an address that moves to another peer.** When an address went to another peer, up to 256 KiB of an answer could still wait in the send buffer, and the new peer got it. A request of the earlier peer could also get the rights of the new one. The PeerAPI now ends the requests and connections of an address that changes its owner. TCP sequence numbers now start from a random seed.
  * Limit: this makes the window much smaller, but does not close it. The tunnel can get a new network map before the PeerAPI does. Until the PeerAPI has it too, data can still go to the new peer, and a request of the new peer, for instance an upload, is treated as one of the old peer. [#1071](https://github.com/GeiserX/tailscale-rs/issues/1071) has the details.

### Upgrade notes

[`UPGRADING.md`](https://github.com/GeiserX/tailscale-rs/blob/v0.70.0/UPGRADING.md#0700) has every step. Look at these first:

* **Loopback routes:** a route for a loopback address, such as `127.0.0.1/32`, no longer reaches the service there. Let the service listen on another address of its host, and advertise a route for that address. A dial to a loopback address through an exit node ends with a timeout.
* **WhoIs:** an expired peer is no longer named if the tailnet has an exit node, or a subnet router whose routes cover its address.
* **Funnel:** `Device::listen_funnel` with `funnel_only` returns an error if `Config::peerapi_port` is not set.
* **C:** `ts_config` has a new last field. Compile your code again with the new header.
* **Windows:** exit nodes and accepted subnet routes are new there. A whole node with an exit node has not run on a Windows machine yet, so test it before you depend on it.

### ⚠ BREAKING CHANGES

* **runtime,control:** `ExitNodeSuggestion` has a new field `location`. `Location.priority` is an `i64` and no longer a `usize`. A node is suggested only if it offers both `0.0.0.0/0` and `::/0`.

### Features

* advertise IPv6 subnet routes ([7ac75d6](https://github.com/GeiserX/tailscale-rs/commit/7ac75d62fe8e037c267dc3cf42ac6277e8a3a215))
* **bindings:** offer ACME certificates and Funnel in C and Python ([93a9698](https://github.com/GeiserX/tailscale-rs/commit/93a96983fa13bdaa9c7fa256f03f59b7102d20cb))
* **control:** allow the app connector in TUN mode ([117d6ae](https://github.com/GeiserX/tailscale-rs/commit/117d6ae56071c566e82adf6c970aee0df9c2b996))
* **forwarder:** accept IPv6 TCP and UDP flows ([a95d1f8](https://github.com/GeiserX/tailscale-rs/commit/a95d1f8ccfe18ee18f88cbdab2a8cfe3db673139))
* **forwarder:** answer pings to IPv6 hosts behind a subnet route ([d925fea](https://github.com/GeiserX/tailscale-rs/commit/d925feac4ea1bc406fb133b1d7db75be76d6c00b))
* **forwarder:** dial IPv6 destinations of subnet routes and exit traffic ([3b2479b](https://github.com/GeiserX/tailscale-rs/commit/3b2479bd910901e647a5133ed61c2bf03216d4d5))
* **funnel:** allow `funnel_only` in TUN mode with a PeerAPI ([d9e355e](https://github.com/GeiserX/tailscale-rs/commit/d9e355e8b1fb5e357e3d7bf9bfa013d026ca0568))
* **health:** warn about a peer relay server next to an exit node ([3e759b9](https://github.com/GeiserX/tailscale-rs/commit/3e759b960a1f8ed11fd66c764547838d3eb8fd34))
* **netstack:** report which endpoints a stack has open ([24e869b](https://github.com/GeiserX/tailscale-rs/commit/24e869ba23569a751ecc445f2a5ac22be91641c9))
* **runtime,control:** rank exit-node suggestions by location and traffic steering ([66813bc](https://github.com/GeiserX/tailscale-rs/commit/66813bc002ea67d2e19ecb64e4a66ae39ccf53cc))
* **runtime:** admit UnsignedPeerAPIOnly peers under tailnet lock ([21c19c9](https://github.com/GeiserX/tailscale-rs/commit/21c19c9773160530f941d4118ba97d7019ed9045))
* **runtime:** answer the program's own DNS questions in TUN mode ([4157914](https://github.com/GeiserX/tailscale-rs/commit/415791432fa082f17aeabf7816a73e2e7f9dc816))
* **runtime:** give IPv6 packets for advertised routes to the forwarder ([690908f](https://github.com/GeiserX/tailscale-rs/commit/690908fcb22ee3992878eeae814a9350fb4c402e))
* **runtime:** let a program listen and dial while its node runs in TUN mode ([77a4633](https://github.com/GeiserX/tailscale-rs/commit/77a463354394821aea209b52441ca90182fb247d))
* **runtime:** let UnsignedPeerAPIOnly peers open the PeerAPI ([f9c5569](https://github.com/GeiserX/tailscale-rs/commit/f9c5569ff24bb877ab0e82ac9d6d4bd351172d7d))
* **runtime:** serve the PeerAPI in TUN mode ([a24394d](https://github.com/GeiserX/tailscale-rs/commit/a24394de93b6a5fe10b279eab988a5b735e1148c))
* **windows:** support exit nodes and subnet routes in TUN mode ([6334974](https://github.com/GeiserX/tailscale-rs/commit/6334974685b7c4dbb0a0a4e136ae15274dda34aa))


### Bug Fixes

* **checks:** find sockets that the forwarder check missed ([60c56ff](https://github.com/GeiserX/tailscale-rs/commit/60c56ff3154d8017127e1bd07723dd775c68a3cf))
* **control:** do not advertise a 4via6 route that leads nowhere ([70bed96](https://github.com/GeiserX/tailscale-rs/commit/70bed96975d1b8956ed87ebf2426d048732380a3))
* **control:** keep the text of a web client refusal out of the error text ([3b68691](https://github.com/GeiserX/tailscale-rs/commit/3b6869154f13d4b4f7cb6b69fffbf1a4ddd2ba05))
* **control:** retry a token exchange whose dial got no answer ([fd4991e](https://github.com/GeiserX/tailscale-rs/commit/fd4991e8cb4b50c8670affc0dfa143f0546b1e61))
* **control:** tell a web client request that timed out from a network error ([07e9ac2](https://github.com/GeiserX/tailscale-rs/commit/07e9ac287811f1afc3daea3b165463c4b4748a41))
* **dataplane:** refuse packets of a peer from a loopback address ([18f9761](https://github.com/GeiserX/tailscale-rs/commit/18f97617301511478a6930367a8ef5c2e66c69c7))
* **deps:** take etherparse 0.19.2 for RUSTSEC-2026-0720 and RUSTSEC-2026-0721 ([28b44fc](https://github.com/GeiserX/tailscale-rs/commit/28b44fc72266dcbd211ac9842248c47dcc0f85d4))
* **forwarder:** keep a UDP flow after a datagram that the destination refused ([0d06ca0](https://github.com/GeiserX/tailscale-rs/commit/0d06ca0d390e1c30e2a35099e0f4a8235f82b40e))
* **forwarder:** reach a 4via6 address through a 4via6 route only ([30eea6d](https://github.com/GeiserX/tailscale-rs/commit/30eea6d3099c90f9169dcd1ab7b4de74e6ca9d36))
* **forwarder:** refuse Teredo addresses for exit traffic ([63276a2](https://github.com/GeiserX/tailscale-rs/commit/63276a262be703dac7641748d57a8ad80db878d3))
* **forwarder:** stop losing a UDP datagram when the idle timer fires ([06449cc](https://github.com/GeiserX/tailscale-rs/commit/06449cca781ab7cc8fca126efa3344ce3cf1a0d1))
* **forwarder:** stop losing the packet that opens a port ([eeef3bb](https://github.com/GeiserX/tailscale-rs/commit/eeef3bb8f72b53a27cebe0b3d9f003b5cae745c8))
* **funnel:** a listener that is ready after the device stopped ends too ([3c0ca11](https://github.com/GeiserX/tailscale-rs/commit/3c0ca11f32a1e294c3b1a9055b69d1c3e7cfefe5))
* **funnel:** a listener that is ready keeps its hands off the next reservation ([e3559c1](https://github.com/GeiserX/tailscale-rs/commit/e3559c1596ad745ad969468d47290ab1dba3d5ac))
* **funnel:** end a listener with its device and with its runtime ([93ccd58](https://github.com/GeiserX/tailscale-rs/commit/93ccd58878dd10b5e4ef90a6013d923e9122abc7))
* **funnel:** free a port with its socket, and let TLS listeners hold theirs against Serve ([3cb325c](https://github.com/GeiserX/tailscale-rs/commit/3cb325c532f3cb16a29114c1a4f2f4a8159e15f9))
* **funnel:** keep a closing port taken, and give the bindings a PeerAPI port ([38f2b74](https://github.com/GeiserX/tailscale-rs/commit/38f2b74df2dad3cbaec57e79bdcbfeab61f58a78))
* **funnel:** refuse a port that Serve and Funnel both want ([1179815](https://github.com/GeiserX/tailscale-rs/commit/1179815be4232d2b01f2081aa7f58e7e93d395df))
* **health:** see a relay server on a node without a direct socket ([dc95f53](https://github.com/GeiserX/tailscale-rs/commit/dc95f53d99a8fe58837fb698b2aa423e3577e22e))
* **host-net:** keep Linux TUN routes and DNS when netfilter fails ([99dd133](https://github.com/GeiserX/tailscale-rs/commit/99dd13328eb5e9861d28351a41f88c8f96fa74d2))
* **host-net:** name every bypass of the exit node in use after a failed apply ([e78a5f4](https://github.com/GeiserX/tailscale-rs/commit/e78a5f4d70b2abe5a126c9726399c624f7e38655))
* **host-net:** name every IP version that goes around the exit node ([4f066ad](https://github.com/GeiserX/tailscale-rs/commit/4f066ad3a1410c1ec246b56ffeba477883b65ac9))
* **host-net:** name the IP family that goes around the exit node beside a refused route ([588358b](https://github.com/GeiserX/tailscale-rs/commit/588358bc4416d83286ce24507c45f60ae4cc91d3))
* **host-net:** name the IP family that goes around the exit node beside every failed apply ([9dc2be4](https://github.com/GeiserX/tailscale-rs/commit/9dc2be4e89e5e4261c4470e898e47c55d1247fdc))
* **host-net:** say that a family goes around the exit node only when it does ([0e7ef95](https://github.com/GeiserX/tailscale-rs/commit/0e7ef9556d101ecd59732a1dcbd54c87364e6337))
* **host-net:** take the family that goes around the exit node from the routes in place ([8f4b469](https://github.com/GeiserX/tailscale-rs/commit/8f4b469dfff71981be70c6eda4879080a0c59505))
* **host-net:** use a firewall tool that is installed after the node starts ([0811a55](https://github.com/GeiserX/tailscale-rs/commit/0811a55f95f1b18adc6ea5b517a9feea986d73b6))
* keep the UDP port without IPv6, and health messages apart ([12796cd](https://github.com/GeiserX/tailscale-rs/commit/12796cd6929330856a894b5917b01d6a0461fec5))
* **loopback:** fail a dial to a name before the first netmap at once ([a4c6f4a](https://github.com/GeiserX/tailscale-rs/commit/a4c6f4af8dde28c00a8e24709ae7f6b7b75d118d))
* **magic_dns:** let the highest node ID win a shared address ([852a00d](https://github.com/GeiserX/tailscale-rs/commit/852a00d7d7ab43f9f65dab60dfc1157c2daca4a7))
* **magicdns:** name a live peer before an expired one with its address ([d540d8a](https://github.com/GeiserX/tailscale-rs/commit/d540d8a86668eaba61c94ba691e1fa2094871e8f))
* **magicsock:** bound retries when a relay is unreachable ([ef350ef](https://github.com/GeiserX/tailscale-rs/commit/ef350efb75c3f41b104c14c2c17d72427456da1c))
* **magicsock:** do not go back to the old port after a failed port change ([0e49238](https://github.com/GeiserX/tailscale-rs/commit/0e49238d816100a3e2c45a6d4ef58e6268a52869))
* **magicsock:** keep an older relay out after a direct address is removed ([c595874](https://github.com/GeiserX/tailscale-rs/commit/c5958744e62f8e63772bad2c67755c88b009544d))
* **magicsock:** keep five relay binds available after trust lapses ([de2516b](https://github.com/GeiserX/tailscale-rs/commit/de2516b85668182fc5b86f50c7a804c9b49806a8))
* **magicsock:** keep probing the last relay until the next bind succeeds ([319f521](https://github.com/GeiserX/tailscale-rs/commit/319f521ba82a27f9f040ca2a9b6fc258bc996de9))
* **magicsock:** ping back from the running relay bind ([4840b5f](https://github.com/GeiserX/tailscale-rs/commit/4840b5fc1a82ace2b6bef513172cfdb278cc0b06))
* **magicsock:** reject relay pongs queued on an old socket ([202218d](https://github.com/GeiserX/tailscale-rs/commit/202218d878b57910e4dbce51092a6c56378bac5f))
* **magicsock:** stop copies to older paths after errors and timeouts ([4e4c8f1](https://github.com/GeiserX/tailscale-rs/commit/4e4c8f13a63984aefe66ee1693a658cb293cbcda))
* **magicsock:** stop copying to an older relay after a direct send fails ([8baec55](https://github.com/GeiserX/tailscale-rs/commit/8baec55b5824274dad1114a603df8195d59af964))
* **magicsock:** stop periodic pings after a relay times out ([3c4ee4a](https://github.com/GeiserX/tailscale-rs/commit/3c4ee4a11586bde019a7eec967ef52961fd3c7d2))
* **netstack:** free a connection whose accept was cancelled after the reply ([29bb833](https://github.com/GeiserX/tailscale-rs/commit/29bb833594115e296166bcfe06fa37e6098c50ff))
* **netstack:** let a program reach its own listeners by its own address ([6376957](https://github.com/GeiserX/tailscale-rs/commit/6376957ce37b1c227c6ea3d7cb2a39170ca8d485))
* **netstack:** send the reset of a dial that AbortTcp ends ([fb34a44](https://github.com/GeiserX/tailscale-rs/commit/fb34a44bdccaa43a4769e8e1cdbae098db2695e2))
* **netstack:** use random TCP sequence numbers, with a new seed after AbortTcp ([ac55a92](https://github.com/GeiserX/tailscale-rs/commit/ac55a92dd941b8be8ec99432be0cc73e355c545e))
* **peerapi:** abort for the next network map while an address waits for the filter ([cfe822f](https://github.com/GeiserX/tailscale-rs/commit/cfe822f07b7f8a49f97caf529124a6bf682efc37))
* **peerapi:** abort the connections of an address that gets its first peer too ([78da068](https://github.com/GeiserX/tailscale-rs/commit/78da0680e879dd9cd8f4f914b311c464cf8327a9))
* **peerapi:** check the sender at each read and write of a request ([79163ea](https://github.com/GeiserX/tailscale-rs/commit/79163eadb3e5c06195375be06b5094269a6d88c0))
* **peerapi:** check the sender of a DNS request again after its body ([3cbc006](https://github.com/GeiserX/tailscale-rs/commit/3cbc006436dbfba825d822a7a3ad9e188a9de0e8))
* **peerapi:** drop an unsent answer when its address goes to another peer ([2104ab6](https://github.com/GeiserX/tailscale-rs/commit/2104ab6e963b3e69e74934b227d41786a2d0a685))
* **peerapi:** end a request when its address goes to a peer outside tailnet lock ([578fab4](https://github.com/GeiserX/tailscale-rs/commit/578fab45d7359c0515dbee709aae301f6c043e40))
* **peerapi:** give a peer rights only at an address that no setting gives to another ([d3deffc](https://github.com/GeiserX/tailscale-rs/commit/d3deffcd089d3ce3b4d3c069b6223dfd5b479aa8))
* **peerapi:** judge a request by the peer that sent it ([2e3a3a3](https://github.com/GeiserX/tailscale-rs/commit/2e3a3a3b02a7a863050d3a059df10bf6972c8d13))
* **peerapi:** know a peer by every address it has ([a2bff6c](https://github.com/GeiserX/tailscale-rs/commit/a2bff6c02623ac086b5dc2dd72f9fe1b60923736))
* **portmapper:** keep the delete target when an UPnP retry is refused ([f8bfbc5](https://github.com/GeiserX/tailscale-rs/commit/f8bfbc532369efd089b822c172013bdf56deb48e))
* **portmapper:** retire unanswered v1 creates after a successful retry ([f890e34](https://github.com/GeiserX/tailscale-rs/commit/f890e34c4f45efed5e58eccb52ed64174b07c4a2))
* **runtime:** answer a reverse lookup for every address of a node ([a0caff9](https://github.com/GeiserX/tailscale-rs/commit/a0caff9b73e2f24663ede54c27cbcaa5d993d21d))
* **runtime:** find the peer that has the route to a shared address ([b84ece7](https://github.com/GeiserX/tailscale-rs/commit/b84ece759656b0787badea910198ec83d57dea5e))
* **runtime:** give the sockets the node's address before the TUN device runs ([a558eb9](https://github.com/GeiserX/tailscale-rs/commit/a558eb92886357766a866e28e2726be619f85d07))
* **runtime:** keep an exit node private until the host has its routes ([a3311f7](https://github.com/GeiserX/tailscale-rs/commit/a3311f7e37185129f919a96bed17a97d9aee9165))
* **runtime:** keep concurrent relay port changes in order at control ([04760bf](https://github.com/GeiserX/tailscale-rs/commit/04760bfbb9c399ab1fe40d0b1bca52c36687c349))
* **runtime:** keep fragments for a socket of the program from the kernel ([58d661d](https://github.com/GeiserX/tailscale-rs/commit/58d661d0327155d31068abcc773b9ddd93843370))
* **runtime:** keep the ports of Serve when its config is set again ([71d1d8f](https://github.com/GeiserX/tailscale-rs/commit/71d1d8ff2d14f7149503315eea9e608bb0ac564a))
* **runtime:** name a peer in WhoIs only if no setting gives its address to another ([f2bb15c](https://github.com/GeiserX/tailscale-rs/commit/f2bb15c10c5ffd473bd4034601e053f4ed939897))
* **runtime:** name the peer that the tunnel takes an address from ([e7c5c2d](https://github.com/GeiserX/tailscale-rs/commit/e7c5c2ddf6a5cc4ca89ab8c0204aa3f2eef9d1bb))
* **runtime:** obey debug-disable-upnp and randomize-client-port ([32a392b](https://github.com/GeiserX/tailscale-rs/commit/32a392b38444ab158d40a608a8f96ce0854256e8))
* **runtime:** refuse to switch exit nodes when IPv4 would go around the new one ([7483add](https://github.com/GeiserX/tailscale-rs/commit/7483addc5e6d11758192004c56970796efbabb34))
* **runtime:** return an error when the host refuses the exit routes ([f4bb621](https://github.com/GeiserX/tailscale-rs/commit/f4bb6218a66caa8ca6c1b2a0e7ac8ac337961278))
* **runtime:** show control's health messages as plain text ([e04f254](https://github.com/GeiserX/tailscale-rs/commit/e04f254faca697eacf8552a4a8b7bd4a44e362eb))
* **runtime:** show the messages control sends in the node's health ([242b347](https://github.com/GeiserX/tailscale-rs/commit/242b347072a0831d0fcd2a9b0456ece46d7d9ec1))
* **runtime:** stop calling this node online after it lost control ([7283c1b](https://github.com/GeiserX/tailscale-rs/commit/7283c1b803c8b2e25d659c3c4dd3c9889bcdb10a))
* **runtime:** take an exit node for the first one until it was in use ([7876f51](https://github.com/GeiserX/tailscale-rs/commit/7876f51c2bbe7e5a913a7d50e1c7ecfd1c0c5bc7))
* **runtime:** tell control about the host's IPv6 and firewall ([6ddaa25](https://github.com/GeiserX/tailscale-rs/commit/6ddaa25a62e05387b52f12d0a735dbf9cff40989))
* **serve:** end every port wait of a listener when the device stops ([3c0b04c](https://github.com/GeiserX/tailscale-rs/commit/3c0b04cd391063ce37105c3ccde7ee7a05216dec))
* **serve:** end the wait for a port when the device stops ([ca9a970](https://github.com/GeiserX/tailscale-rs/commit/ca9a9700a1dddf5ac820c85e85bf588a1aa22fad))
* **serve:** let a Funnel or TLS listener bind a port that Serve just gave up ([22bd843](https://github.com/GeiserX/tailscale-rs/commit/22bd8434e035d783ad428c85253d799dd9a22b5b))
* **status:** say that this node is online before its first netmap ([e872edf](https://github.com/GeiserX/tailscale-rs/commit/e872edf3e29806d2a6e7e84e7608e73b5b177cec))
* **taildrop:** keep the send buffer off the stack of the caller ([32de8ec](https://github.com/GeiserX/tailscale-rs/commit/32de8ec3a5ec31a65cb0650a20e0235d19195ce9))
* **tsnet:** keep `HaveNodeKey` false after a logout and a restart ([86d5773](https://github.com/GeiserX/tailscale-rs/commit/86d5773cbc7e2fb8a827bbf2007fe5aa809040f3))
* **tsnet:** report a stored node key before the login ([d2017ab](https://github.com/GeiserX/tailscale-rs/commit/d2017abdba241e1d6cddc001b12cc686b6ec949c))
* **windows:** accept another exit node only with the tailnet IPv4 address on the adapter ([a3b044b](https://github.com/GeiserX/tailscale-rs/commit/a3b044b52dc9c3ec632d16399ee05b7e42e8e702))
* **windows:** do not guess which family goes around the exit node ([5b5f0ac](https://github.com/GeiserX/tailscale-rs/commit/5b5f0ac92147fb7477e59c9145447dc54e010fbf))
* **windows:** keep peer relay traffic and IPv6 where the exit node expects them ([dc3d7e0](https://github.com/GeiserX/tailscale-rs/commit/dc3d7e05819328c99ca865344571fca85c23cda3))
* **windows:** say so when the state of the routes cannot be read before an apply ([558360f](https://github.com/GeiserX/tailscale-rs/commit/558360f57a018292dbb955bad85b6f14570c8cc4))

<!-- changelog.d -->
### Change details

* **acme:** **Breaking:** The certificate client refuses an ACME server with an `http://` URL.
- `advertise_app_connector = true` now also works in TUN mode, with `peerapi_port` set.
* **bindings:** The C and Python bindings have an optional `acme` Cargo feature. With it they get certificates and accept TLS and Funnel connections.
  In C, with `TAILSCALE_ACME` defined for the header: `ts_get_cert_pair`, `ts_cert_pair_free` (which wipes the private key), `ts_listen_tls_listener`, `ts_listen_funnel`, `ts_funnel_accept`, `ts_funnel_stream_read`, `ts_funnel_stream_write`, `ts_funnel_stream_close` and `ts_funnel_close_listener`.
  In Python: `CertPair`, `Device.cert_pair`, and `Device.get_certificate`, `Device.listen_tls` and `Device.listen_funnel` with real certificates.
* **bindings:** `ts_config` in C and `connect` in Python and Elixir have the new setting `peerapi_port`. Public Funnel connections need it.
  **Breaking:** C code must be compiled again with the new header, because `ts_config` has a new field. `ts_listen_tls` always returns `-1`, because it cannot return a listener. In Python, `listen_tls` and `listen_funnel` raise `ValueError` for a target other than `"accept"`. See `UPGRADING.md`.
* **tls:** The new `Device::listen_tls_streams` binds a port in the tailnet and returns the TLS connections. `Device::set_serve_config` refuses that port while the listener is open.
* **runtime:** `Device::health`, `Device::health_state` and `Device::watch_health` now show the messages
  that control asks a node to show (`DisplayMessages`, and the older `Health` list). They were
  decoded and then dropped. Each one is a warning with the code `control-health.<id>`. A
  message loses its action when the action's URL is not allowed: a node on Tailscale's own control
  server takes only `tailscale.com` URLs. Control characters in a message are shown as spaces.
* **exit-node:** `Device::suggest_exit_node` supports traffic steering. If control turns it on, exit nodes are ranked by the priority of their location, and a node that control reports offline can still be suggested if a route check has reached it. If control turns on client-side reachability without route checks, a node that control reports offline can be suggested too. An expired node is not suggested.
  Without traffic steering, if no exit node has a home region, as with Mullvad ones, the priority decides between the nearest ones. A suggestion has the `Location` of the node if control sent one.
  **Breaking:** `ExitNodeSuggestion` and `ts_runtime::exit_node_suggest::ExitNodeCandidate` have a new field `location: Option<Location>`, and `ExitNodeCandidate` has `node_id`. `Location.priority` is an `i64` and no longer a `usize`, so it can be negative. A node is suggested only if it offers both `0.0.0.0/0` and `::/0`. See `UPGRADING.md`.
* **forwarder, runtime, control:** A node can be a subnet router and an exit node for IPv6.
  `advertise_routes` and `set_advertise_routes` keep IPv6 and 4via6 prefixes, which they dropped
  before. TCP, UDP and pings to hosts on the subnet work. If the host has no IPv6, a connection is
  refused at once, so clients fall back to IPv4.
  * **Changed:** an exit node with `forward_exit_egress` now carries IPv6 traffic from the host's own
    IPv6 address. Before, it refused that traffic. With an upstream proxy it still refuses it.
  * `ts_control` has the new functions `filter_advertise_routes` and `is_4via6`.
  * A program with its own `ts_forwarder::RealDialer` now gets IPv6 destinations too.
* **funnel:** `Device::listen_funnel` (without `funnel_only`) and `Device::set_serve_config` refuse a port that the other one has. Before, one of the two got no connections. With `funnel_only`, Funnel can still share a port with Serve.
* **funnel:** `Device::listen_funnel` with `funnel_only` returns an error if `peerapi_port` is not set, because no connection could arrive.
* **magicsock:** When a direct address becomes unreachable, packets no longer also go to an older peer relay. The same applies when a peer relay fails or either address stops answering. Packets still travel over DERP.
* **Linux:** If netfilter setup fails, the TUN interface, routes and DNS can still
  come up. Health warnings now name the missing firewall command. Once `nft` or
  `iptables` is installed, the next retry uses it.
* **control,runtime,host_net:** The node now tells control whether its host has IPv6 (`OSHasIPv6`),
  whether IPv6 reaches the internet (`WorkingIPv6`), and which Linux firewall it uses and why
  (`FirewallMode`, for example `nft-inuse`). `WorkingIPv6` is left out while `enable_ipv6` is off,
  because the node sends no IPv6 probe then. New: `ts_control::Ipv6Facts`,
  `ControlHandle::set_ipv6`, `ControlHandle::set_firewall_mode` and `HostNet::firewall_mode`.
* **peerapi:** The PeerAPI knows a peer by every address that control gave it. It refused a peer that
  used another address than its first IPv4 or IPv6 one.
* **magicsock:** Traffic no longer returns too early to a peer relay after a network change. It uses DERP until the relay answers on the new connection.
* **magicsock:** A connection through a peer relay is kept while the node sets up a new one.
* **runtime:** When relay port changes overlap, peers now see the relay setting that matches the last change.
* **magicsock:** When a peer loses its last direct address, traffic no longer goes back to an older peer relay that stopped answering.
* **runtime:** MagicDNS answers a reverse lookup for every address that control gave a node. It knew
  only the first IPv4 and the first IPv6 address.
* **netstack:** a program without a TUN device can connect to its own listeners by its node's own
  tailnet addresses, over TCP and UDP, IPv4 and IPv6. The connection timed out before.
* **status:** `Device::status` and the LocalAPI status now say that this node is online while its own
  map poll is open. They repeated what the last netmap said, so a node that lost control
  stayed online.
* **runtime:** A Serve port that stays in the config keeps working when the config is set again. The
  new listener could start before the old one was closed, and then the port had none.
* **runtime:** In TUN mode, `Device::set_exit_node` now waits until the routes are in the host, and puts
  back those that another program deleted. When the host refuses them and has no exit routes, the call
  returns `InternalErrorKind::HostRoutesFailed` and the node keeps the selection it had before. Before
  the first network map and after the node key expired, the call only stores the selection.
* **Breaking:** `ts_runtime::ErrorKind` has the new variant `HostRoutesFailed`, and
  `ts_host_net::HostNetError` has `PartialFamily`, for an exit node that is in use although one IP
  family goes around it. A `match` without a wildcard arm needs both. `ts_host_net::HostRoutes` has the
  new field `new_exit_node`. The new methods `HostNet::has_exit_routes` and
  `HostNet::restore_exit_routes` have defaults, so an own `HostNet` still builds.
* **linux:** A node in TUN mode refuses a new exit node when the TUN interface has IPv6 and the kernel
  has policy routing for IPv4 but not for IPv6, because IPv6 traffic would go around the exit node. Disable IPv6 on the
  interface to use the exit node for IPv4 only.
* **runtime:** The PeerAPI and WhoIs name the peer whose packets the tunnel takes from an address. They could
  name another one if control gave one address to two peers, or if a route covered the address of an
  expired peer. If the peer that sends from an address does not have it, WhoIs finds nobody.
  MagicDNS gives the name of a live peer before the name of an expired one that has the same address.
* **tsnet:** The LocalAPI status has `HaveNodeKey` as soon as a node starts on a key that control
  accepted before, and no longer after a logout, also after a restart. The stored identity
  now says whether control accepted its key. One from an earlier version does not, so there
  `HaveNodeKey` stays false until the first netmap.
* **tsnet:** `Server::loopback`, `Server::local_client`, `Device::loopback` and
  `Device::http_connector` no longer need a netmap, so a program can read the login state from the
  LocalAPI. A connection fails with `Error::NotConnected` until the node has a netmap.
* **taildrop:** `send_file` no longer needs almost all of a 2 MiB thread stack in a debug build. Its
  64 KiB buffer is now on the heap.
* **control:** An OAuth or workload identity token exchange now retries a dial that got no answer in
  30 seconds, up to `auth_exchange_attempts`. It waited for the operating system to give
  up and then ended. An attempt with a workload identity still ends after 10 seconds, whatever it
  waits for, and is then retried too.
* **http:** The `connect_tcp` and `connect_tls` functions of `ts_http_util::http1` and
  `ts_http_util::http2` give up on a dial after 30 seconds (`Error::Timeout`) and on a TLS handshake
  after another 10. The dials around the tunnel have no such limit.
* **runtime:** A program can now open listeners and dial while its node runs in TUN mode:
  `tcp_listen`, `udp_bind`, `listen_tls`, `tcp_connect`, `dial`, the loopback proxy,
  SSH and Serve. Before, all of them returned `UnsupportedInTunMode`. A listener takes the
  connections of peers to its port, also when a program of the host listens on that port. All other
  ports stay with the host. `listen_funnel` with `funnel_only` now returns an error in TUN mode
  without `peerapi_port`, because public connections cannot arrive then.
* **runtime:** `query_dns`, and `dial` with a name that is not a node's, now work in TUN mode. They
  ask the node's own MagicDNS, as in netstack mode. Before, they returned `UnsupportedInTunMode`.
* **runtime:** A node in TUN mode can now serve its PeerAPI. With `peerapi_port` set, peers can send
  it files, use its DNS when it is their exit node, and pass on public Funnel connections. Before,
  the start failed with `UnsupportedInTunMode`. Only peers reach the port, through the tunnel. The
  packet filter and `block_incoming` apply to it.
* **forwarder:** The relay for subnet routes and exit traffic no longer loses a UDP datagram that
  arrives when its idle timer fires. The timer fires for the first time when a port opens, so the
  first datagram of a flow was the most likely one to be lost. `Forwarder::all_ports` could lose the
  packet that opens a port in the same way.
* **forwarder:** A UDP flow goes on after a datagram that the destination refused. Before, the client got
  no more replies on that flow, also when the destination answered later.
* **magicsock:** If a peer relay stays unreachable for five seconds, the node stops checking it and sending it extra copies of traffic carried by DERP.
* **runtime,dataplane:** With tailnet lock on, a peer that control marks `UnsignedPeerAPIOnly`, such as
  a Funnel ingress node, is no longer dropped for its missing signature. It can open the
  PeerAPI and nothing else, whatever the packet filter says. The PeerAPI takes Funnel ingress from it
  if it has that capability, and refuses it files and DNS. New: `DataPlane::peerapi_only_peers`,
  `DataPlane::peerapi_only_sources` and `PeerApiOnlySources`.
* **runtime,portmapper,magicsock:** Two node attributes from control now take effect, also when they
  change while the node runs. `debug-disable-upnp` turns UPnP off in the port mapper.
  `randomize-client-port` moves the node from the port in `Config::wireguard_listen_port` to a random
  one, and back when control takes the attribute away. A port that is busy then is tried again at the
  next link change. New: `MagicSock::rebind_to_port` and
  `PortMapper::set_upnp_enabled`. `Client::set_upnp_enabled(true)` no longer overrides
  `TS_DISABLE_UPNP`.
* **magicsock:** With `enable_ipv6` on a host without IPv6, a rebind now keeps the UDP port. It took a
  random one.
* **portmapper:** A permanent UPnP port mapping is now removed at cleanup even if the router's answer was lost and a later request was refused.
* **Breaking:** `WebClientError` is now `#[non_exhaustive]` and has two new variants, so a `match`
  on it needs a wildcard arm. `Timeout` tells a wait that ran out of time from a `NetworkError`.
  `BadHttpResponse` carries the status and the text of a refusal by control. The text can name the
  session, so it is only in the `body` field and not in the `Display` or `Debug` text. The crate
  root now re-exports the web client types.
* **windows:** A node in TUN mode on Windows can now use an exit node and accept subnet routes. Before,
  a config with one of them did not start. The exit node only routes: it has no firewall that stops
  traffic around it. `docs/caveats.md` lists what can leave outside the exit node.
* **windows:** In TUN mode, MagicDNS now gets answers from DNS servers that it reaches over the tailnet,
  the DNS of an exit node included. PeerAPI pings work too.
<!-- /changelog.d -->

## [0.69.0](https://github.com/GeiserX/tailscale-rs/compare/v0.68.0...v0.69.0) (2026-12-23)

### Security

Update if your node runs with `block_incoming` on, uses an exit node or accepts subnet routes.

* **Shields up covers every address of the node.** With `block_incoming` on, an address that control assigned later, or that a new VIP service brought, stayed open to the peers that the tailnet's rules allow, until control sent the next packet filter. In TUN mode without `enable_ipv6`, the node's IPv6 address was not covered at all. The node now refuses inbound connections to all its current addresses. This affects every release since 0.17.0.
* **Source address spoofing by an exit node or a subnet router is refused.** The exit node in use could send packets under this node's own tailnet address, and so could a peer whose accepted subnet route covers that address. `whois` then attributed the connection to this node itself. With IPv6 on, such a peer could also use the IPv4 address of any node, written as an IPv6 address. The tailnet's rules still had to allow the connection. The node now drops these packets.

Other changes to what a peer or a user can reach:

* What a program sends to its node's own tailnet address no longer goes to the exit node or to a subnet router.
* A peer that control marks as jailed can no longer open new connections to this node or through it. This is a packet filter, not complete isolation: the peer can still answer what this node sends to it. Answers over UDP and SCTP are matched by address and port, and are not tied to one peer yet ([#954](https://github.com/GeiserX/tailscale-rs/issues/954)).
* The SSH server applies policy rules that name a user, reject rules included. If your policy rejects users by name, update. A session ends when the policy no longer allows it.
* A DNS query no longer goes out through the previous exit node after a switch.
* The debug output of `WifConfig` no longer shows its secrets.

### Upgrade notes

**Rust**

* **Struct literals and exhaustive matches:** several public structs have new fields, and several enums have new variants. End a literal with `..Default::default()` where the type has a default, and give a `match` a wildcard arm. The breaking changes below name the types.
* **Pings:** `ping_typed` returns a `PingError` instead of a `String`. Call `to_string()` on it for the text. `PingError::Net` is gone.
* **Startup:** the node answers calls while it registers. `Device::ipv4_addr`, `ipv6_addr` and `self_node` fail with `Error::NotConnected` when the node needs a login or an approval. `get_certificate`, `cert_pair` and `listen_tls` fail at once before the first network map. Wait for `Device::self_node` or `Server::up` first.
* **Registration errors:** an HTTP error from control is now `RegistrationError::Control`, not `AuthRejected`.
* **Funnel:** a second `listen_funnel` for a port in use fails. Drop the first receiver before you listen again. The listener now also accepts connections from the tailnet. Set `funnel_only` to keep it public only.
* **MagicDNS in netstack mode with `enable_ipv6`:** a name with both addresses gives only the IPv4 address, unless control sets `magicdns-aaaa` for the node.
* **LocalAPI:** the body of `/localapi/v0/status` is now the `ipnstate.Status` JSON, not the earlier snake_case object.

**tsnet**

* A persistent `Server` with neither `dir` nor `store` now keeps its identity in `tsnet-<program>` in the user's configuration directory. Before, each start registered a new node, so you can have old ones to delete in the admin console. To keep the old behaviour, set `ephemeral = true` or pass a `MemStore`.

**Python**

* `TcpStream.recv`, `TcpListener.accept` and `UdpSocket.recvfrom` start when you await them. Wrap the call in `asyncio.ensure_future` to run it in the background or to call `cancel`.

**Elixir**

* Received payloads and the keys of a `Tailscale.Keystate` are binaries now, not lists of integers.
* `listen_funnel` and `listen_service` return the listener instead of `{:ok, :ok}`.
* A port outside 0 to 65535 raises `ArgumentError`, or returns an error where the call already did so for a wrong argument.

**C**

* `ts_config` has the new last field `auto_update_check`. Build your program again with the new header.

**Windows**

* Known limitation: on a host whose IPv4 and IPv6 default routes are on different interfaces, a network change can close a working IPv6 relay connection. The node then reconnects. Follow-up on [#954](https://github.com/GeiserX/tailscale-rs/issues/954).

### ⚠ BREAKING CHANGES

* **ssh:** ssh::ChannelContext has a new public field, src_login. Code that builds one must set it, and a pattern that lists every field must add it or `..`.
* **runtime,control:** a struct literal of `PingResult` needs the new field or `..Default::default()`.
* **host-net,runtime:** `ts_host_net::HostDns::nameservers` is a `Vec<IpAddr>`.
* **runtime:** in netstack mode with `enable_ipv6`, MagicDNS answers with the IPv4 address only for a node that has both, unless control sets `magicdns-aaaa` on this node.
* **host-net,runtime:** `ts_host_net::HostNetError` has a new variant, `Address`.
* **device:** say why a ping failed instead of calling every failure a timeout
* **tsnet:** `CertError` has the new variant `NoNetmap`. Before the first network map, `Device::get_certificate`, `Device::cert_pair`, `Device::listen_tls` and `Server::cert_pair` fail at once instead of waiting.
* **device:** let a program with its own link monitor report a lost network
* **runtime:** do not call a temporary control error a rejected login
* **runtime:** answer requests while the first registration is in progress
* **runtime:** the runtime message `control_runner::CurrentDerpMap` is gone. Use `Runtime::derp_map`.
* **control:** `UserProfile` has the new field `profile_pic_url`. The wire types `Login`, `User` and `UserProfile` hold `profile_pic_url` as text, not as a `Url`.
* **portmapper:** `ts_portmapper::probe_tool::ProbeOptions` has the new field `upnp`.
* **elixir:** a match on `{:ok, :ok}` has to take the listener.
* **elixir:** these results are binaries now. A list of bytes is still accepted as an argument.
* **funnel:** a second `Device::listen_funnel` for a port in use fails with `FunnelError::Listen` instead of replacing the first listener. In geiserx_ts_runtime, `FunnelIngressSlot` maps `host:port` targets to sinks, `FunnelManager::advertise` and `advertise_with_control` take the target, and `FunnelSlot::reserve` with `FunnelReservation::listen` replaces `FunnelSlot::listen`.
* **ssh:** `ts_control::Config` has the new public field `ssh_servers`. A literal that lists every field must add `ssh_servers: Default::default()`, and a pattern that lists every field must add it or `..`.
* **control,magicsock,runtime:** wire peer relay server into engine, config, Hostinfo and status
* **status:** fill TaildropTarget and ExtraRecords in Status and LocalAPI /status
* **taildrop:** add resume checksums, ranged resume sender, and client-scoped partial cleanup
* **device:** `StatusNode` has the new fields `rx_bytes`, `tx_bytes`, `last_handshake` and `in_engine`. `ts_tunnel::Event` has a new variant and is now `#[non_exhaustive]`.
* **device:** `Status` has a new field `client_version` and `ts_control::Sideband` a new field `client_version`. In `ts_control_serde`, `ClientVersion::latest_version` is a `Cow<str>` and `notify_url` an `Option<Cow<str>>`.
* **python:** `TcpListener.accept` and `UdpSocket.recvfrom` return a plain awaitable instead of an `asyncio.Future`, and start when they are awaited. Wrap the call in `asyncio.ensure_future` to call future methods such as `cancel`, to run it in the background, or to pass it to `asyncio.wait`.
* **python:** `recv` returns a plain awaitable instead of an `asyncio.Future`, and starts reading when it is awaited. Wrap it in `asyncio.ensure_future` for future methods or to read in the background.
* **status:** the LocalAPI `/localapi/v0/status` body is now the `ipnstate.Status` JSON instead of the earlier snake_case object. `Status`, `StatusNode` and `TailnetStatus` have new public fields, so code that builds them by hand must set them. `Location::from_hostinfo` is replaced by `Node::extra.host`.
* **control:** Config and WifConfig have a new public field, auth_exchange_attempts. A literal that lists every field must set it to 1 or end with ..Default::default().
* **control,runtime:** CertError has the new variant NotCertDomain; a caller that matches every variant needs an arm for it.
* **runtime:** support encrypted DoH DNS upstreams with a table of public resolvers and UDP fallback ([#1038](https://github.com/GeiserX/tailscale-rs/issues/1038))
* **funnel:** serve tailnet connections on a Funnel listener ([#1021](https://github.com/GeiserX/tailscale-rs/issues/1021))
* **status:** StatusNode has three new public fields, so a struct literal must set them (Vec::new(), None and false keep the old meaning).
* **runtime:** let Linux TUN routers change firewall settings without restarting ([#1018](https://github.com/GeiserX/tailscale-rs/issues/1018))
* **host-net:** protect Linux TUN forwarding and masquerade subnet traffic ([#1015](https://github.com/GeiserX/tailscale-rs/issues/1015))
* **netstack:** Exhaustive Config literals need tcp_receive_buffer_size: None to keep the shared ring size.
* **tsnet:** keep a default Server's identity across restarts ([#1024](https://github.com/GeiserX/tailscale-rs/issues/1024))
* **packetfilter:** keep capability sources written with JSON escapes ([#1006](https://github.com/GeiserX/tailscale-rs/issues/1006))
* **control,runtime:** ts_control::Config gains a public c2n_state field.
* **control:** answer liveness and typed pings from control ([#986](https://github.com/GeiserX/tailscale-rs/issues/986))
* **host_net:** keep split-DNS suffixes out of Linux search domains and send tailnet PTR lookups to MagicDNS ([#1002](https://github.com/GeiserX/tailscale-rs/issues/1002))

### Features

* **auditlog:** add persistent per-profile audit log client, Noise RPC, and disconnect policy ([d328ed9](https://github.com/GeiserX/tailscale-rs/commit/d328ed9a629e4783b84d0744595a444bd48e74f8))
* **bindings:** let C and Python programs do what only Rust ones could ([#1042](https://github.com/GeiserX/tailscale-rs/issues/1042)) ([2dd5eaa](https://github.com/GeiserX/tailscale-rs/commit/2dd5eaa606cf335c2fa716656e63d13f5f9caf8d))
* **control,magicsock,runtime:** wire peer relay server into engine, config, Hostinfo and status ([e62501f](https://github.com/GeiserX/tailscale-rs/commit/e62501fcfca8c68c270e1b6b58ee9e82f03b60fc))
* **control,runtime:** run a subnet-mode app connector in netstack mode ([e1cac81](https://github.com/GeiserX/tailscale-rs/commit/e1cac81ccb9949ac4a42f88e1f39d697f7bc3ffa))
* **control,runtime:** serve c2n debug prefs, component-logging, netmap, and health routes ([#1012](https://github.com/GeiserX/tailscale-rs/issues/1012)) ([9d8cf38](https://github.com/GeiserX/tailscale-rs/commit/9d8cf38bf8717be9b76a2dc0bd3d5878a575264a))
* **control,ssh:** add Hostinfo sshHostKeys builder and OpenSSH key extractor ([#1000](https://github.com/GeiserX/tailscale-rs/issues/1000)) ([24c8f84](https://github.com/GeiserX/tailscale-rs/commit/24c8f8430a28d65f403165cc247f7d7fef1e623d))
* **control,ssh:** add per-hold Noise client reuse for SSH check actions ([#998](https://github.com/GeiserX/tailscale-rs/issues/998)) ([142f7e2](https://github.com/GeiserX/tailscale-rs/commit/142f7e285a513cc28d28d86d33e935cbd57f3b7b))
* **control:** add auth_exchange_attempts retry for OAuth and WIF token exchange ([2b370b5](https://github.com/GeiserX/tailscale-rs/commit/2b370b5f0ce5fd87078112fa049e89cb8985104d))
* **control:** add Noise helpers for web client auth init and wait ([284f210](https://github.com/GeiserX/tailscale-rs/commit/284f2109069160ff406062b017832b56c58c2383))
* **control:** answer liveness and typed pings from control ([#986](https://github.com/GeiserX/tailscale-rs/issues/986)) ([df5c9c4](https://github.com/GeiserX/tailscale-rs/commit/df5c9c4c86a1662530b9bc0f482eedc4e20729f9))
* **control:** map registration Tailnet Lock errors to InternalErrorKind::TailnetLock ([#995](https://github.com/GeiserX/tailscale-rs/issues/995)) ([30e7baa](https://github.com/GeiserX/tailscale-rs/commit/30e7baa88c6196000c48d424553a22a3e5419c3e))
* **control:** populate Hostinfo cloud and Linux distro fallbacks across register, logout, and map requests ([#994](https://github.com/GeiserX/tailscale-rs/issues/994)) ([870b3e1](https://github.com/GeiserX/tailscale-rs/commit/870b3e113ee26de345a3968d345bbdc8906a4835))
* **control:** prefer post-quantum TLS to control ([c581426](https://github.com/GeiserX/tailscale-rs/commit/c5814268e5b71719900f3c672a2bc41155600310)), closes [#1051](https://github.com/GeiserX/tailscale-rs/issues/1051)
* **dataplane,runtime:** run ICMPv4 and ICMPv6 pings via dataplane injection in TUN and netstack modes ([74d7204](https://github.com/GeiserX/tailscale-rs/commit/74d7204047e31456757fecae299d085808ecbd54))
* **dataplane,runtime:** send, match, and answer TSMP pings ([4550e54](https://github.com/GeiserX/tailscale-rs/commit/4550e54294dc0593e42bbccfe60e4c407dd81f3a))
* **derp:** delay IPv4 dial by 200ms when IPv6 is preferred ([#985](https://github.com/GeiserX/tailscale-rs/issues/985)) ([4e15fc7](https://github.com/GeiserX/tailscale-rs/commit/4e15fc7372dd85e98e672508f977e22dc167fc24))
* **device:** change the update-check preference on a running device ([a0c3802](https://github.com/GeiserX/tailscale-rs/commit/a0c3802d7f230b2fad59085a1d3cd13c8e3a3d8c))
* **device:** count each peer's traffic and handshakes ([72cb77b](https://github.com/GeiserX/tailscale-rs/commit/72cb77b3c668a4e6c8e2c772807710223d7d46ca))
* **device:** let a daemon print the Hostinfo the node sends to control ([#1034](https://github.com/GeiserX/tailscale-rs/issues/1034)) ([be5a95b](https://github.com/GeiserX/tailscale-rs/commit/be5a95b0334fe96085ca09e0b525205a9b92799f))
* **device:** let a daemon read health changes, user profiles, the DERP map and cert status ([#1011](https://github.com/GeiserX/tailscale-rs/issues/1011)) ([a4d7510](https://github.com/GeiserX/tailscale-rs/commit/a4d75106f731fb4b24186d8331a7b24b7a8eda3d))
* **device:** let a program with its own link monitor report a lost network ([b4e3bf1](https://github.com/GeiserX/tailscale-rs/commit/b4e3bf1c68c6eec55a5b7dcc59c9c306c25ee954))
* **device:** let a running device reauthenticate without losing its tunnel ([#979](https://github.com/GeiserX/tailscale-rs/issues/979)) ([3f4106a](https://github.com/GeiserX/tailscale-rs/commit/3f4106aaa83a094024a158ea3b7b9749dd53348e))
* **device:** look up a node by its node key ([#1025](https://github.com/GeiserX/tailscale-rs/issues/1025)) ([fead0f4](https://github.com/GeiserX/tailscale-rs/commit/fead0f45004745b04fdd78f1d911680a8314d15a))
* **device:** report which overlapping routers this node can reach ([#1019](https://github.com/GeiserX/tailscale-rs/issues/1019)) ([ae889bf](https://github.com/GeiserX/tailscale-rs/commit/ae889bfcb5f124c2096076db536e73e5792c195b))
* **device:** say which client version control offers ([fa7ee81](https://github.com/GeiserX/tailscale-rs/commit/fa7ee81d5b47378a88c10d625abe320fa976fe0e))
* **device:** stop a node that other callers still hold ([6f35886](https://github.com/GeiserX/tailscale-rs/commit/6f35886c2aee450b6c0303922b409774b536946c))
* **elixir:** expose peer WireGuard states, traffic counters, client version, IPN bus and typed pings ([f9472f3](https://github.com/GeiserX/tailscale-rs/commit/f9472f37318a15be76c30924cd4bc4ef38c07e5b))
* **elixir:** return the Funnel and Service listeners ([3a446b1](https://github.com/GeiserX/tailscale-rs/commit/3a446b1ca7c48162b0487253b28859ea0105b53f))
* **ffi:** expose peer WireGuard states, traffic counters, client version and typed pings ([27f625e](https://github.com/GeiserX/tailscale-rs/commit/27f625e6dccd58f1a1bbcc83285032b58a76db62))
* **ffi:** run the Tailscale SSH server from C ([49a42fe](https://github.com/GeiserX/tailscale-rs/commit/49a42feeab85f6d06bae9df9c91134788b297d24))
* **funnel:** serve several Funnel ports at the same time ([8c523d1](https://github.com/GeiserX/tailscale-rs/commit/8c523d1da2a9468b668032263d134eaf1ba1bbd7))
* **funnel:** serve tailnet connections on a Funnel listener ([#1021](https://github.com/GeiserX/tailscale-rs/issues/1021)) ([5a8cd2a](https://github.com/GeiserX/tailscale-rs/commit/5a8cd2a18552f019b9841f079fc987b8bfdb4b26))
* **host_net:** set up addresses, routes and DNS on Windows ([9f2591a](https://github.com/GeiserX/tailscale-rs/commit/9f2591a4087348596010911e9b8ae9c931831cb8))
* **host-net,runtime:** let a TUN host use its tailnet IPv6 address ([988f2ee](https://github.com/GeiserX/tailscale-rs/commit/988f2ee7cfd876cdd8c5a5ccccc72f06022c8ef1))
* **host-net,runtime:** register the IPv6 MagicDNS address with the OS ([a17a301](https://github.com/GeiserX/tailscale-rs/commit/a17a301f8532dd3bc38f85a9f21cd99386747fb7))
* **host-net:** protect Linux TUN forwarding and masquerade subnet traffic ([#1015](https://github.com/GeiserX/tailscale-rs/issues/1015)) ([47950df](https://github.com/GeiserX/tailscale-rs/commit/47950dfe30599b5179ff46034f4258768ed4675c))
* **ipn:** tell a watcher the WireGuard state of each peer ([5560891](https://github.com/GeiserX/tailscale-rs/commit/556089155f3692e58902573d5f80e2f3fe474167))
* **magicsock,runtime:** ask peer relay servers for endpoints so hard-NAT peers stop riding DERP ([#1020](https://github.com/GeiserX/tailscale-rs/issues/1020)) ([908136e](https://github.com/GeiserX/tailscale-rs/commit/908136e4383610c6be1e8939ef710e2174bdcd4a))
* **magicsock,runtime:** support disco pings over DERP when no direct path is trusted ([6049b51](https://github.com/GeiserX/tailscale-rs/commit/6049b51237ed38203e08d4b9cdcd890cdafaa0e9))
* **magicsock:** discover the path MTU to peers when control asks ([d8d09b7](https://github.com/GeiserX/tailscale-rs/commit/d8d09b7cc1b0bf63157777e1110788843feaf5e3))
* **magicsock:** implement UDP peer relay server ([a3deb7f](https://github.com/GeiserX/tailscale-rs/commit/a3deb7f6802df3c39f66f8b2e4d9055eef916cb9))
* **magicsock:** probe how long an idle UDP path lives when control asks ([321ac4f](https://github.com/GeiserX/tailscale-rs/commit/321ac4f6070c14494f7f680a5d673e7fb49c8f3e))
* **netcheck:** add a full netcheck report, IPv6 STUN, bind options, and prefer-IPv6 signal ([#1014](https://github.com/GeiserX/tailscale-rs/issues/1014)) ([09cfa66](https://github.com/GeiserX/tailscale-rs/commit/09cfa66e42615f9e9981549587f8c365a8fb058a))
* **netstack:** let high-latency flows use a larger receive ring without doubling send memory ([#1017](https://github.com/GeiserX/tailscale-rs/issues/1017)) ([f55d176](https://github.com/GeiserX/tailscale-rs/commit/f55d176cc80037b5aac3784df7400077f93d3eae))
* **packet:** parse and build TSMP pings and pongs ([#992](https://github.com/GeiserX/tailscale-rs/issues/992)) ([4b9eb6b](https://github.com/GeiserX/tailscale-rs/commit/4b9eb6babfa489a9bae0b13d11605cacb6b4db12))
* **portmapper:** add UPnP-IGD port mapping so UPnP-only routers get direct paths ([#993](https://github.com/GeiserX/tailscale-rs/issues/993)) ([4b76cb0](https://github.com/GeiserX/tailscale-rs/commit/4b76cb077229e64d07935b46a2393a9be63e2e38))
* **portmapper:** check UPnP-IGD with the one-shot probe ([e7893e3](https://github.com/GeiserX/tailscale-rs/commit/e7893e3c821ac89f209243733fdccd74956ec051))
* **python:** expose peer WireGuard states, traffic counters, client version, IPN bus and typed pings ([bb7664f](https://github.com/GeiserX/tailscale-rs/commit/bb7664fa954ce0c5940e6923d5565c09eec6cac2))
* **runtime,control:** report the URL a PeerAPI ping reached ([7d00c93](https://github.com/GeiserX/tailscale-rs/commit/7d00c9390138952c53f14b4ce6982693a6a73fc0))
* **runtime:** declare capability 152 and enable hybrid WireGuard handshakes ([#972](https://github.com/GeiserX/tailscale-rs/issues/972)) ([dcf43bb](https://github.com/GeiserX/tailscale-rs/commit/dcf43bb6d15deab9995d31cc0bd72df7a9d27ce0)), closes [#898](https://github.com/GeiserX/tailscale-rs/issues/898)
* **runtime:** let Linux TUN routers change firewall settings without restarting ([#1018](https://github.com/GeiserX/tailscale-rs/issues/1018)) ([9d75340](https://github.com/GeiserX/tailscale-rs/commit/9d75340550a8e69d6282ebf2417f25e03a2f9e96))
* **runtime:** run control's disco, ICMP and PeerAPI pings ([#999](https://github.com/GeiserX/tailscale-rs/issues/999)) ([11c1b2a](https://github.com/GeiserX/tailscale-rs/commit/11c1b2abc5316cf291038ebc586587e9cac5d19b))
* **runtime:** support encrypted DoH DNS upstreams with a table of public resolvers and UDP fallback ([#1038](https://github.com/GeiserX/tailscale-rs/issues/1038)) ([9661219](https://github.com/GeiserX/tailscale-rs/commit/96612195974c340ab78fcef2b4057419ac159e3a))
* **runtime:** support PeerAPI pings in TUN mode via TUN-bound socket ([90b829d](https://github.com/GeiserX/tailscale-rs/commit/90b829d9f90d88108abe8b6f48489c71ab65b859))
* **serve:** let the backend of a forwarded port ask WhoIs who is calling ([3dc25da](https://github.com/GeiserX/tailscale-rs/commit/3dc25da284ac0968a9c09705c64f460b22c63f10))
* **ssh:** advertise the running SSH server's host keys to control ([e1a4a43](https://github.com/GeiserX/tailscale-rs/commit/e1a4a43b6950563f8ed2d591ee31eb61d76df56d))
* **ssh:** name the owner of the source node in session recordings ([a82bdd4](https://github.com/GeiserX/tailscale-rs/commit/a82bdd44048236b9a2e305910110984ea1ff45c3))
* **status:** fill TaildropTarget and ExtraRecords in Status and LocalAPI /status ([9b5aa22](https://github.com/GeiserX/tailscale-rs/commit/9b5aa22b987ad9dcf9e22d3fdd47425094df2793))
* **status:** report each peer's location, primary routes and recent activity ([#1016](https://github.com/GeiserX/tailscale-rs/issues/1016)) ([0551416](https://github.com/GeiserX/tailscale-rs/commit/0551416a7074f576fb1a333f060da9e3f392e07d))
* **status:** report who owns a node, what it runs and what this node is doing ([179794f](https://github.com/GeiserX/tailscale-rs/commit/179794fd18b364e1d73fc1e3bad0d2095931b4ac))
* **taildrop:** add resume checksums, ranged resume sender, and client-scoped partial cleanup ([66ae669](https://github.com/GeiserX/tailscale-rs/commit/66ae6699401b85b85a2111fbd072f8d35104d299))
* **tka:** add Tailnet Lock write operations and multi-node init ([#1030](https://github.com/GeiserX/tailscale-rs/issues/1030)) ([194538a](https://github.com/GeiserX/tailscale-rs/commit/194538ab0becac98c774e63f212fc516688df5c9))
* **tsnet:** honour TSNET_FORCE_LOGIN and a caller's Funnel TLS setup ([8ad402b](https://github.com/GeiserX/tailscale-rs/commit/8ad402b74c6df00741ed7c8f86b60e118c4d099c))
* **tsnet:** keep a default Server's identity across restarts ([#1024](https://github.com/GeiserX/tailscale-rs/issues/1024)) ([be687bd](https://github.com/GeiserX/tailscale-rs/commit/be687bd221ed820cc47ab9f62d4fc4d3ad770d50))
* **windows:** bind underlay sockets to default interface and follow link changes ([6b78624](https://github.com/GeiserX/tailscale-rs/commit/6b7862461cb5c4a22ee9112d08ae4f84de4ebd1d))


### Bug Fixes

* **auditlog,taildrop,relay:** keep queued audit records and never mix two file transfers ([651b45e](https://github.com/GeiserX/tailscale-rs/commit/651b45e342841d5765d365fb4824884d1496e0f8))
* **build:** make macOS libraries that macOS 27 loads ([ddb56bb](https://github.com/GeiserX/tailscale-rs/commit/ddb56bb6c588b5af026c98682475731d9220036b))
* close what the review of this train found ([47c98d4](https://github.com/GeiserX/tailscale-rs/commit/47c98d4d56149d97ee61accfd95727bae705422a))
* **control,derp:** reach a server with an IPv6 address over TLS ([22d141b](https://github.com/GeiserX/tailscale-rs/commit/22d141be9b6ca46139f46b68480a217b604e3dfb))
* **control,runtime:** retry a 5xx with a broken body, and always report a Funnel start ([df57fea](https://github.com/GeiserX/tailscale-rs/commit/df57fead78184413cfe8b810ea8993223dfda6b3))
* **control,runtime:** stop one runtime renewing another's certificates with the wrong keys ([#1037](https://github.com/GeiserX/tailscale-rs/issues/1037)) ([15b8bbf](https://github.com/GeiserX/tailscale-rs/commit/15b8bbf739badbfb4231fb4c8fe619a4cd43cf48))
* **control:** answer control's requests when their path is percent-encoded ([2f81c8a](https://github.com/GeiserX/tailscale-rs/commit/2f81c8a351804922b80b4c1b0c1142d0227cca03))
* **control:** keep the secrets of WifConfig out of debug output ([6d754b6](https://github.com/GeiserX/tailscale-rs/commit/6d754b6847ecfb1b3b34d94fdf559e5a036187e5))
* **control:** keep the user's profile picture ([0e5d0b9](https://github.com/GeiserX/tailscale-rs/commit/0e5d0b970ad539d54ba969f3c5aa076abef462dd))
* **control:** name the old node key when logging out during a rotation ([a0c752e](https://github.com/GeiserX/tailscale-rs/commit/a0c752ecf82a8ffc24724d42970747b189b42ec1))
* **control:** push HostInfo.IngressEnabled updates when Funnel starts or stops ([3dc2d9d](https://github.com/GeiserX/tailscale-rs/commit/3dc2d9d5c6e3ba5074b63975cfc7ba1b34a0dc0a))
* **control:** stamp ControlTime before the Debug.SleepSeconds pause ([#1053](https://github.com/GeiserX/tailscale-rs/issues/1053)) ([9b1f822](https://github.com/GeiserX/tailscale-rs/commit/9b1f8227172f65c3776c2617f6673580021077cc))
* **control:** tell control the node's NetInfo at registration, and stop sending unchanged ServicesHash updates ([#1032](https://github.com/GeiserX/tailscale-rs/issues/1032)) ([abf389c](https://github.com/GeiserX/tailscale-rs/commit/abf389cfc183ec30e55d073e4d80a5220f133f84))
* **control:** use a plain client secret as the auth key, build without tokio ([#1004](https://github.com/GeiserX/tailscale-rs/issues/1004)) ([a12c1c4](https://github.com/GeiserX/tailscale-rs/commit/a12c1c454715878c9baef02412842edf29b6fa64))
* **dataplane:** build without default features ([f543838](https://github.com/GeiserX/tailscale-rs/commit/f543838ccb66d3d40d3a0c1d1ba43f94d0586963))
* **dataplane:** deliver decrypted packets without the sender's padding ([3bb08b3](https://github.com/GeiserX/tailscale-rs/commit/3bb08b3866d046cb2781eb90ac5db395ec8d7a59))
* **dataplane:** drop packets that are too large to encrypt ([4ecf989](https://github.com/GeiserX/tailscale-rs/commit/4ecf989ffa788c159728198afa74e34a91608079))
* **dataplane:** keep packets with a forged source out of captures ([258f963](https://github.com/GeiserX/tailscale-rs/commit/258f9632cc3c7e30a24368f18cb185c0fdd5b7b5))
* **dataplane:** stop a jailed peer from opening connections to this node ([633fb29](https://github.com/GeiserX/tailscale-rs/commit/633fb29a73dfcab8a89850f55bc888d7f2338841))
* **deps:** record ts_packetfilter_serde's tracing dependency in Cargo.lock ([48cd7ae](https://github.com/GeiserX/tailscale-rs/commit/48cd7ae5ccc84f73804ef79e5899d62ee828a53a))
* **derp,runtime:** send NotePreferred and remove observed routes on PeerGone ([#991](https://github.com/GeiserX/tailscale-rs/issues/991)) ([d487646](https://github.com/GeiserX/tailscale-rs/commit/d48764656e7b1dd5fc297f92896ec108e2edcfb4))
* **device:** keep a file send from filling the stack of its caller ([374d581](https://github.com/GeiserX/tailscale-rs/commit/374d5812ce42bbaaf893d4be23045f44d092a50b))
* **device:** say why a ping failed instead of calling every failure a timeout ([1864a90](https://github.com/GeiserX/tailscale-rs/commit/1864a9043926bec5efe863900fdd645ba80b3d44))
* **device:** shut runtime down explicitly when channel setup fails or is cancelled ([#980](https://github.com/GeiserX/tailscale-rs/issues/980)) ([b228a4a](https://github.com/GeiserX/tailscale-rs/commit/b228a4ab5e114ba7d42cb0d94502c52c93f8b36e))
* **dns:** keep encrypted DNS off the host network while an exit node is configured ([22ad917](https://github.com/GeiserX/tailscale-rs/commit/22ad917af6a2e4f057536f24ee275dfcdfef1101))
* **dns:** refuse an http:// upstream when there is no DNS view to route it ([78232e2](https://github.com/GeiserX/tailscale-rs/commit/78232e21cac894339482a8ce0400b42b31c69810))
* **elixir:** build the native library under its renamed crate name ([fa02362](https://github.com/GeiserX/tailscale-rs/commit/fa02362ac799bd6d864e093573d7e44b0907d04b))
* **elixir:** keep the VM running while calls wait for a peer or the network map ([42707d5](https://github.com/GeiserX/tailscale-rs/commit/42707d52ad7366eb04eba7c239bb8891481b9b43))
* **elixir:** keep the VM running while processes wait on idle sockets ([de13e56](https://github.com/GeiserX/tailscale-rs/commit/de13e56c31461b4e36aa07526595042c1a023913))
* **elixir:** pass payloads and keys as binaries ([08c01d6](https://github.com/GeiserX/tailscale-rs/commit/08c01d690d0f62e8bbd33a1f140d5e459cbea04f))
* **elixir:** refuse a port that does not fit instead of using another one ([6e2857d](https://github.com/GeiserX/tailscale-rs/commit/6e2857d51c5c6932b9874f77d34e7bd30b73b15e))
* **exit_node:** check state-dir read access and Windows hard links, document network-monitor feature ([#977](https://github.com/GeiserX/tailscale-rs/issues/977)) ([8fcd565](https://github.com/GeiserX/tailscale-rs/commit/8fcd56587ea9e1f0b0e12765bb7922e29843c76d))
* **forwarder:** let a flow retry when its held SYN is lost ([#1052](https://github.com/GeiserX/tailscale-rs/issues/1052)) ([e76b056](https://github.com/GeiserX/tailscale-rs/commit/e76b0562cdf723f6dbc427340f89faa1b0fcc23d))
* harden UPnP parsing and correct the c2n debug answers ([8199a90](https://github.com/GeiserX/tailscale-rs/commit/8199a90c82c563f3ebce55cac2df6456002b5cb0))
* **health:** keep a health watch served when receivers or runtimes come and go ([edf89ee](https://github.com/GeiserX/tailscale-rs/commit/edf89eee834203ea4d80245c7aeb041fd8c9c1ae))
* **health:** say "Network down" when the host has no network, instead of "Out of sync" ([#1031](https://github.com/GeiserX/tailscale-rs/issues/1031)) ([5d5b28a](https://github.com/GeiserX/tailscale-rs/commit/5d5b28a31058db6841815e858a231b6beea1d47d))
* **health:** start the not-in-map-poll grace at the disconnect ([#1007](https://github.com/GeiserX/tailscale-rs/issues/1007)) ([22d5263](https://github.com/GeiserX/tailscale-rs/commit/22d52633983cb0b433cd7d618cf450b6eb07c8eb))
* **host_net:** accept interface names with a dash, an underscore or a dot ([7e009a5](https://github.com/GeiserX/tailscale-rs/commit/7e009a55c3f0addcaef2349ec93e1fe763083d50))
* **host_net:** keep split-DNS suffixes out of Linux search domains and send tailnet PTR lookups to MagicDNS ([#1002](https://github.com/GeiserX/tailscale-rs/issues/1002)) ([a9d66fa](https://github.com/GeiserX/tailscale-rs/commit/a9d66fa25da17939e62501e77e2a665343c8964d))
* **host_net:** keep the DNS settings of other nodes on the same Mac ([8e948c2](https://github.com/GeiserX/tailscale-rs/commit/8e948c2cd42f916bdaafea902deccff04a30b784))
* **host_net:** write macOS split DNS as one resolver file per domain ([a384f12](https://github.com/GeiserX/tailscale-rs/commit/a384f120c66f58b28befe07d32e1906560f6d9b7))
* **host-net:** keep IPv6 MagicDNS on Windows when adapter has IPv6 ([da6ec1e](https://github.com/GeiserX/tailscale-rs/commit/da6ec1e4e07e0eb4a2bbf12c49b9099efa531899))
* **host-net:** remove our netfilter hooks even when a chain must stay ([dc769a2](https://github.com/GeiserX/tailscale-rs/commit/dc769a2d85a4d7887fac00df94614e27045d138c))
* **host-net:** say why a second TUN node on a Mac does not start ([295e2b4](https://github.com/GeiserX/tailscale-rs/commit/295e2b474726cbbfbcdfc0951f26dd4e83e84313))
* **host-net:** take over the netfilter chains a crashed run left ([609de1f](https://github.com/GeiserX/tailscale-rs/commit/609de1f3fb04289ae439c4f31cb343987bcc5e64))
* **host-net:** try an IPv6 route again when its command could not run on macOS ([30d6094](https://github.com/GeiserX/tailscale-rs/commit/30d6094866e0a26c5fce56ba57758691838d6866))
* **http:** name only the path in an upgrade request, and the port in Host ([e1ac575](https://github.com/GeiserX/tailscale-rs/commit/e1ac575edb1b38f87512798c094c7a93e5840233))
* keep a forced login waiting for the network, and UPnP targets until a full scan ([fcdec91](https://github.com/GeiserX/tailscale-rs/commit/fcdec919a40d76331b86c1140cd9c25c86a7cffd))
* keep an SSH shell's input at end-of-file, and settle the review findings ([dbe2cec](https://github.com/GeiserX/tailscale-rs/commit/dbe2cece4fc4eba9b2df5f3168aa747ff5f0af00))
* keep closed and unprobed state from outliving its owner ([e4aa20e](https://github.com/GeiserX/tailscale-rs/commit/e4aa20eac0b244024cb047172bfd434f260d8648))
* keep exact path bytes, copied retries and CNAME bounds ([e98fd0e](https://github.com/GeiserX/tailscale-rs/commit/e98fd0e618708942edb0a62d7422b877e55574a3))
* keep split DNS scoped when only reverse zones are left ([a15d7e0](https://github.com/GeiserX/tailscale-rs/commit/a15d7e0612091cccd4f7397f08c6694e59075287))
* **magicsock,runtime:** keep sending to a peer relay while its path is rechecked ([4922013](https://github.com/GeiserX/tailscale-rs/commit/4922013b8da94d997d6bd8e78f0fe297e818aecc))
* **magicsock,runtime:** stop late relay offers and roamed peers from stalling a path ([7589eca](https://github.com/GeiserX/tailscale-rs/commit/7589ecaecd0b900b51a20badf9753bc527582b41))
* **magicsock:** do not count an unsent relay ping against the path ([cf72dfd](https://github.com/GeiserX/tailscale-rs/commit/cf72dfdd6606ca70ee647dbb1bb9e4bf4987fdec))
* **magicsock:** do not lose the reply to a STUN request sent during a rebind ([0773e54](https://github.com/GeiserX/tailscale-rs/commit/0773e540cf76240d5cd483fe95067e92de9453b7))
* **magicsock:** keep a peer's relay path when its disco key changes ([7fe7251](https://github.com/GeiserX/tailscale-rs/commit/7fe72518922cfe57bd1e6841a84d23e21fe92150))
* **magicsock:** keep the optional UDP copy from waiting on a missing socket ([70fafc9](https://github.com/GeiserX/tailscale-rs/commit/70fafc95af375576e4a3a2e59e217c35b6c777af))
* **magicsock:** learn a roamed peer's new source from its authenticated data ([#1013](https://github.com/GeiserX/tailscale-rs/issues/1013)) ([7b264e8](https://github.com/GeiserX/tailscale-rs/commit/7b264e8e22846b86f59b92d85e2fedd50d17051b))
* **magicsock:** let a relayed pong sent before a rebind confirm the relay path again ([#1009](https://github.com/GeiserX/tailscale-rs/issues/1009)) ([a0db319](https://github.com/GeiserX/tailscale-rs/commit/a0db3192242b645a5586f3705b686a3c70665a2f))
* **magicsock:** rank two addresses of one peer relay by latency ([8acaae8](https://github.com/GeiserX/tailscale-rs/commit/8acaae8430023f0741a1dc6f144eb849ee960a74))
* **magicsock:** reach IPv4 peers from a dual-stack socket on macOS ([9ddd782](https://github.com/GeiserX/tailscale-rs/commit/9ddd78287a918772fa0bcef712d02e0843beb412))
* **magicsock:** stop a stale socket error from rebinding the socket that replaced it ([#1001](https://github.com/GeiserX/tailscale-rs/issues/1001)) ([a3b2342](https://github.com/GeiserX/tailscale-rs/commit/a3b2342cd9d99cf8b26ccd19dc616060e02dbbb9))
* **netcheck:** bound the captive portal response and keep the IPv6 gate ([ef8f593](https://github.com/GeiserX/tailscale-rs/commit/ef8f593a3feb4cdd0ed5ab9ba9b5da530c789c02))
* **netcheck:** keep a home region that still sends DERP frames ([574c70c](https://github.com/GeiserX/tailscale-rs/commit/574c70c220e00c442513678fb01d8147471a041e))
* **netcheck:** report the NAT mapping of the socket that carries WireGuard ([414819e](https://github.com/GeiserX/tailscale-rs/commit/414819e898a64651255adeeb07dc8f76442ad5df))
* **netmon:** treat 169.254.x.x as usable on AWS Lambda and Azure App Service ([5bcffc0](https://github.com/GeiserX/tailscale-rs/commit/5bcffc0f861873f1a3d38eedde80e3ed743c159e))
* **netstack:** answer pings to the node's own addresses ([00612b4](https://github.com/GeiserX/tailscale-rs/commit/00612b4cbb82f37bb02afd471252aff54adbb930))
* **netstack:** distinguish peer queue overflows from local drops ([#1010](https://github.com/GeiserX/tailscale-rs/issues/1010)) ([45acee1](https://github.com/GeiserX/tailscale-rs/commit/45acee19f3fca3bedbc8906b890abe703f230dba))
* **netstack:** let a dial wait for the node's first address ([f44e887](https://github.com/GeiserX/tailscale-rs/commit/f44e887c72516c00e777ce136cc18cb52c70f23e))
* **packetfilter:** keep capability sources written with JSON escapes ([#1006](https://github.com/GeiserX/tailscale-rs/issues/1006)) ([9210512](https://github.com/GeiserX/tailscale-rs/commit/9210512d0145c6ad5352564cf46474c0be17b80c))
* **portmapper:** abort in-flight UPnP work when UPnP is disabled ([25ecf9b](https://github.com/GeiserX/tailscale-rs/commit/25ecf9b232746ba27db977add267751ff806fe78))
* **portmapper:** find the gateway when an interface name is not UTF-8 ([7bf700a](https://github.com/GeiserX/tailscale-rs/commit/7bf700a295baa8a9a7d77557d68543126e17150f))
* **portmapper:** track permanent UPnP leases and multi-service delete targets ([7be77b9](https://github.com/GeiserX/tailscale-rs/commit/7be77b98a581f23008c42cf82bdfe709f97b2396))
* **portmapper:** verify and clean up UPnP mappings after lost answers or ambiguous creates ([914bbc0](https://github.com/GeiserX/tailscale-rs/commit/914bbc09ac2e38b025645a8a30057a50dfc7eee9))
* **python:** keep connections and datagrams when accept or recvfrom is cancelled ([874d8c6](https://github.com/GeiserX/tailscale-rs/commit/874d8c6ed3278f06d8e2ed31d6dc50eb4bfaa2e7))
* **python:** keep the bytes of a cancelled recv for the next one ([227e1e8](https://github.com/GeiserX/tailscale-rs/commit/227e1e8321f5ecc899747bb83b111e7aaa55f16f))
* **router:** keep the order of packets to one peer ([07f71e2](https://github.com/GeiserX/tailscale-rs/commit/07f71e23a1bdcf02980a7a4db7d52b5d6da4fe88))
* **runtime,device:** do not tie tailnet IPv6 in TUN mode to the underlay flag ([8f70857](https://github.com/GeiserX/tailscale-rs/commit/8f708575d4762dde9c14e73ac11a5c62af3a4402))
* **runtime:** answer MagicDNS over TCP when IPv6 segments carry padding-only Destination Options ([#990](https://github.com/GeiserX/tailscale-rs/issues/990)) ([96e4e69](https://github.com/GeiserX/tailscale-rs/commit/96e4e690914da47507722a429af9540b87a23fa6))
* **runtime:** answer requests while the first registration is in progress ([22368ca](https://github.com/GeiserX/tailscale-rs/commit/22368cabf1b7e1fb2a86078376a8cdba6ed43cb2))
* **runtime:** answer the DERP map from the cached netmap ([bae8396](https://github.com/GeiserX/tailscale-rs/commit/bae839602239591a031416f8b4f38875be9e4611))
* **runtime:** ask no STUN server while the network is down, and at once after ([ccc9307](https://github.com/GeiserX/tailscale-rs/commit/ccc930740b3d5cb388dfc6c6185181022a39877e))
* **runtime:** ask the new exit node's resolver only once its routes are installed ([7c3a029](https://github.com/GeiserX/tailscale-rs/commit/7c3a0298f0420e5d440be22247928b0b458954bf))
* **runtime:** ask the STUN servers again when the DERP map changes ([e7e6854](https://github.com/GeiserX/tailscale-rs/commit/e7e68543b0fdef92f61cc785fb2f71b3ed882f5d))
* **runtime:** ask the STUN servers for our address at the first peer ([f24886e](https://github.com/GeiserX/tailscale-rs/commit/f24886eec85353ff104ff590b4e0f53d966a1aab))
* **runtime:** bound Funnel handshakes and close route-check gaps ([b81a846](https://github.com/GeiserX/tailscale-rs/commit/b81a846cc129da3a843dd307357618e8db8c3681))
* **runtime:** bound the TUN MagicDNS TCP stack's output and count drops ([#982](https://github.com/GeiserX/tailscale-rs/issues/982)) ([ad93295](https://github.com/GeiserX/tailscale-rs/commit/ad93295136dd99f9b281e4f7b220c17902ebaeea))
* **runtime:** bring a node up when control comes back, instead of stopping at the first registration error ([#1029](https://github.com/GeiserX/tailscale-rs/issues/1029)) ([1b508d0](https://github.com/GeiserX/tailscale-rs/commit/1b508d085f883098520a44f43c5cea29f3290044))
* **runtime:** count a router that answers only over DERP as reachable ([05235c4](https://github.com/GeiserX/tailscale-rs/commit/05235c469efa004847beabcdb88e38463c5435d1))
* **runtime:** decide on MagicDNS AAAA records by the node's addresses ([41e216d](https://github.com/GeiserX/tailscale-rs/commit/41e216d81342c7b26a4e1d86a9b8d269d600ba2e))
* **runtime:** do not call a peer active because of packets it may not have sent ([748a565](https://github.com/GeiserX/tailscale-rs/commit/748a56594af72d76a5cbce7b288f6b36503c48ff))
* **runtime:** do not call a temporary control error a rejected login ([9a54206](https://github.com/GeiserX/tailscale-rs/commit/9a5420699e3ffcb3c4b946d9871abd4639684146))
* **runtime:** do not lose a handshake retry when the peer just got its relay ([388accb](https://github.com/GeiserX/tailscale-rs/commit/388accb40b9bc7c97820c54f19b61368235b65ab))
* **runtime:** do not route through a peer that cannot be reached ([50bfb12](https://github.com/GeiserX/tailscale-rs/commit/50bfb1284a8000371930356c3d147740a382ab70))
* **runtime:** echo DoH FORMERR flags, keep ping replies off the reset budget ([#1003](https://github.com/GeiserX/tailscale-rs/issues/1003)) ([e3596e9](https://github.com/GeiserX/tailscale-rs/commit/e3596e9f8f80689146613f0c3e9ff23a1209a672))
* **runtime:** end DNS queries that the current exit node no longer allows ([650b76e](https://github.com/GeiserX/tailscale-rs/commit/650b76ef2e888e4bd5a72eddfa5acfede1110522))
* **runtime:** get answers from DNS servers in the tailnet in TUN mode ([bcde428](https://github.com/GeiserX/tailscale-rs/commit/bcde4286939b6b261475a685e3a5e32fbb4cfbb3))
* **runtime:** give a failure after an unseen recovery its own start time ([fc2c90d](https://github.com/GeiserX/tailscale-rs/commit/fc2c90d814d05f07cf1c76da3a0a7b01f2d14094))
* **runtime:** give a TUN node the platform's interface name when none is set ([376ca0e](https://github.com/GeiserX/tailscale-rs/commit/376ca0e5c848a40d7fa02827d7cecf688fafcf2b))
* **runtime:** give the names of tailnet IPv6 addresses in reverse lookups ([64e08ff](https://github.com/GeiserX/tailscale-rs/commit/64e08ff2a1fddb9c388f9de9cb66eabd4af796eb))
* **runtime:** keep sending to a peer's last direct address while its path is untrusted ([#989](https://github.com/GeiserX/tailscale-rs/issues/989)) ([1a39367](https://github.com/GeiserX/tailscale-rs/commit/1a393672b0523478f558a6e55233f09fb6a04d81))
* **runtime:** keep shields up for every current address of the node ([0168cfe](https://github.com/GeiserX/tailscale-rs/commit/0168cfedd5c7efbbadabde969b770dcf735fbf1e))
* **runtime:** keep the TUN uplink moving when 256 MagicDNS forwards are in flight ([#984](https://github.com/GeiserX/tailscale-rs/issues/984)) ([cc2c7cb](https://github.com/GeiserX/tailscale-rs/commit/cc2c7cbe222bbdaa6a9a2110295539fa48a67bec))
* **runtime:** leave Apple TVs out of the Taildrop targets ([#1039](https://github.com/GeiserX/tailscale-rs/issues/1039)) ([cb7ba48](https://github.com/GeiserX/tailscale-rs/commit/cb7ba484d997c68e54a7f73c394cd64536cac52a))
* **runtime:** list peers an ACL grant makes Taildrop targets ([#1035](https://github.com/GeiserX/tailscale-rs/issues/1035)) ([66b5f28](https://github.com/GeiserX/tailscale-rs/commit/66b5f2832343a7d3bfafccedf05ec60ca40aae49))
* **runtime:** never re-enrol a removed node on key expiry ([#976](https://github.com/GeiserX/tailscale-rs/issues/976)) ([f563ae8](https://github.com/GeiserX/tailscale-rs/commit/f563ae872f9f3eba29c15f2cba152f1d266be590))
* **runtime:** never send a packet for this node's own address to a peer ([d230f76](https://github.com/GeiserX/tailscale-rs/commit/d230f7633d2ea6b0d62e9e8e751a071ca73d4408))
* **runtime:** never take a peer's packet as this node's own ([dc53c10](https://github.com/GeiserX/tailscale-rs/commit/dc53c1006e9d8796642bcdaaeae671fd9cd6c33e))
* **runtime:** pass live netcheck prefer_ipv6 to DERP dials ([5f27219](https://github.com/GeiserX/tailscale-rs/commit/5f272199bb07d9078308cc2bee4e38f616fd4115))
* **runtime:** re-arm DNS retry on expiry wake, re-probe DERP after in-flight rebind, sample DoH resolver per request ([#978](https://github.com/GeiserX/tailscale-rs/issues/978)) ([e966352](https://github.com/GeiserX/tailscale-rs/commit/e966352697e85322d63a34037785efb34e78e950))
* **runtime:** redial a DERP region for a minute after its last send ([1b36a2d](https://github.com/GeiserX/tailscale-rs/commit/1b36a2db7ad78d8b82fd8fa02078551a84389c04))
* **runtime:** relay an upstream's SERVFAIL or REFUSED promptly instead of waiting out silent resolvers ([197ac29](https://github.com/GeiserX/tailscale-rs/commit/197ac29e17628a97924a0106b553ac7e734446fd))
* **runtime:** report `Running` only when the first network map has come ([28c773e](https://github.com/GeiserX/tailscale-rs/commit/28c773e0bbabe0dd18f2c09041875dd69626b965))
* **runtime:** request ReSTUN on failed DERP dials unless closed, offline, or cancelled ([7ef678d](https://github.com/GeiserX/tailscale-rs/commit/7ef678d53c0b232afa022dbcd31ff397c9f57402))
* **runtime:** reset the DERP reconnect backoff after a clean close ([28fd096](https://github.com/GeiserX/tailscale-rs/commit/28fd096c26534edb455e56bea8603902f09f8d24))
* **runtime:** resolve subnet-routed and exit-node peers for pings ([4b6b5c4](https://github.com/GeiserX/tailscale-rs/commit/4b6b5c460a0e454c0ba1beeaa15ed6e57c4f17da))
* **runtime:** return a macOS host's traffic to its own tailnet IP ([9fc4177](https://github.com/GeiserX/tailscale-rs/commit/9fc4177c9b5014dc134b4c1f0bc6274885a39798))
* **runtime:** route the IPv6 MagicDNS address into the TUN ([7ba22db](https://github.com/GeiserX/tailscale-rs/commit/7ba22dbe8c82fe8d74feb75ae29660d1994c3b6c))
* **runtime:** send CallMeMaybe with the discovery pings ([30b1126](https://github.com/GeiserX/tailscale-rs/commit/30b1126275644c885940305fd9c5881cdc2db2e8))
* **runtime:** send the tailnet's custom DNS records to MagicDNS in TUN mode ([3db0c8a](https://github.com/GeiserX/tailscale-rs/commit/3db0c8a7cdc5e32dc25f55f93f197e14bc7fbb7a))
* **runtime:** shut the runtime down when the TUN data path cannot start ([#981](https://github.com/GeiserX/tailscale-rs/issues/981)) ([7fa53b2](https://github.com/GeiserX/tailscale-rs/commit/7fa53b2ad7eb96017cff2af4f070f4376424889f))
* **runtime:** stop waiting for TCP after a DNS server refuses over UDP ([9469de0](https://github.com/GeiserX/tailscale-rs/commit/9469de0c4c54ce39fb01349ac1488d722088daf2))
* set the experiment variable for each nix package, and close small gaps ([f711264](https://github.com/GeiserX/tailscale-rs/commit/f71126434f81ea47e2b76605490e6032b8cae0cc))
* **ssh:** apply the policy's rules for a user, reject rules included ([ea93532](https://github.com/GeiserX/tailscale-rs/commit/ea93532e3b7c40ea72af6567da1214e90164e4ad))
* **ssh:** close a connection that does not log in within two minutes ([4858863](https://github.com/GeiserX/tailscale-rs/commit/4858863bb1e389b1741084782e8683fac48c408c))
* **ssh:** end the sessions that the policy no longer allows ([6989d53](https://github.com/GeiserX/tailscale-rs/commit/6989d530237d13901590311be9abfbd0d1bd3a0e))
* **ssh:** let a piped command finish after stdin ends, end the shell on a failed event ([#1005](https://github.com/GeiserX/tailscale-rs/issues/1005)) ([026725d](https://github.com/GeiserX/tailscale-rs/commit/026725dada3157cd149b707e518de5ab2367a580))
* stop a STUN sweep when the network goes down during its server lookup ([2cc96e1](https://github.com/GeiserX/tailscale-rs/commit/2cc96e1af411cc2f9ae19ff8b5e78efedc2a6631))
* **taildrop:** refuse a second send of a name to a peer whose address changed ([fe07970](https://github.com/GeiserX/tailscale-rs/commit/fe079705b87cf8da9fc442d3226f4de4496c7f10))
* **tailscale:** fix four dial-by-name DNS edge cases from [#988](https://github.com/GeiserX/tailscale-rs/issues/988) ([#1036](https://github.com/GeiserX/tailscale-rs/issues/1036)) ([1eb650f](https://github.com/GeiserX/tailscale-rs/commit/1eb650fde3179b1f742219c461b49371f5c43aa0))
* **tailscale:** reach IPv6 peers through named TCP, SOCKS5 and HTTP connections ([#983](https://github.com/GeiserX/tailscale-rs/issues/983)) ([f026995](https://github.com/GeiserX/tailscale-rs/commit/f026995754ba9fca12a126cebb1d06fad66a237e))
* **tailscale:** resolve TCP and UDP dial names through tailnet DNS ([#988](https://github.com/GeiserX/tailscale-rs/issues/988)) ([ac3bd3e](https://github.com/GeiserX/tailscale-rs/commit/ac3bd3eba668223043ab947256d756ea80416a85))
* **tka:** refuse a rotation key of the wrong length ([d95e67d](https://github.com/GeiserX/tailscale-rs/commit/d95e67d3727e0e31a721e0043907052c51d026ab))
* **tsnet:** keep waiting for the login through a short control outage ([5dd1a45](https://github.com/GeiserX/tailscale-rs/commit/5dd1a4567cf2a3355fc43125dc3610341659d38b))
* **tsnet:** serve the LocalAPI when the request's path is percent-encoded ([3a09c60](https://github.com/GeiserX/tailscale-rs/commit/3a09c606818eeadb85da67450b7357ade0f3bff1))
* **tsnet:** wait for the node before a listen call asks for a certificate ([9abf32a](https://github.com/GeiserX/tailscale-rs/commit/9abf32a3da3768ca5e9073583a16800618ae4279))
* **tun:** deliver packets before a busy read queue drains ([#1023](https://github.com/GeiserX/tailscale-rs/issues/1023)) ([87044ef](https://github.com/GeiserX/tailscale-rs/commit/87044ef1fc817280cb7f8dbf2698a7da9d0546dd))
* **tun:** drop own disco packets on the TUN device ([6ff33a5](https://github.com/GeiserX/tailscale-rs/commit/6ff33a5f3556760f8e5046b701833f2e3ed9b84f))
* **tun:** keep writing a batch after one refused packet on Linux ([5129201](https://github.com/GeiserX/tailscale-rs/commit/5129201777079e4bca3256110c7cf0f2cd862c8b))
* **tunnel:** avoid idle traffic unless persistent keepalives are requested ([#997](https://github.com/GeiserX/tailscale-rs/issues/997)) ([8555ec0](https://github.com/GeiserX/tailscale-rs/commit/8555ec01aff99790b65dc225a66bdc22cd54e774))
* **windows:** follow the IPv6 default route and the built-in monitor ([7a710c5](https://github.com/GeiserX/tailscale-rs/commit/7a710c52a7de0efbdbc0327bb19935dcc57bd8d0))
* **windows:** keep the IPv4 network state on a host without IPv6 ([7978896](https://github.com/GeiserX/tailscale-rs/commit/797889635d012855e5ad8eca4821467ee40609ff))


### Performance Improvements

* **runtime:** keep the tailnet routes for DNS dials in the DNS view ([744f0d6](https://github.com/GeiserX/tailscale-rs/commit/744f0d6b4730b05f4895a92fa3ccc18203267c2c))
* **runtime:** move traffic to a new direct path without a 2 second delay ([1ae558d](https://github.com/GeiserX/tailscale-rs/commit/1ae558d07243a3b36a68f5f1f5a0feb86f9473b8))

<!-- changelog.d -->
### Change details

* **netstack:** A node in netstack mode now answers a ping to its own tailnet addresses. Before, such pings got no answer, so the node looked offline to `ping`.
- `advertise_app_connector = true` now runs a subnet-mode app connector in netstack mode with `peerapi_port` set. The node advertises the routes that control configures and the IPv4 addresses that it learns from DNS answers for the configured domains. It resolves peers' names with `exit_node_dns`, else with the host's `/etc/resolv.conf`, else with the tailnet's resolvers. It forwards only the ports in `forward_tcp_ports` and `forward_udp_ports`, or all of them with `forward_all_ports`; none is on by default. Learned addresses are not saved across a restart. TUN mode, IPv6 and conn25 apps are not supported.
* **auditlog:** Added the client audit log wire types (`AuditLogRequest`, `ClientAuditAction`, `AUDIT_NODE_DISCONNECT`), the `POST /machine/audit-log` Noise RPC (`ts_control::send_audit_log`, `Device::send_audit_log`) with a classification of errors that can be retried, the persistent per-profile queue with exponential backoff (`AuditLogger`, `FileAuditLogStore` writing `ts-rs-audit-log.json`, `MemoryAuditLogStore`), and the disconnect policy gate (`DisconnectPolicy`, `check_disconnect_policy`).
* **control / config:** **Breaking:** add `auth_exchange_attempts` to `Config` and `WifConfig` for retrying transient OAuth/WIF token-exchange errors.
  Defaults to `1` (values `<= 1` make a single attempt). Values `> 1` retry token exchange on HTTP 5xx and per-attempt deadlines with quadratic backoff (`min(n² s, 30 s)` with 0.5–1.5x jitter), without logging or returning raw response bodies.
  A `Config` or `WifConfig` literal that lists every field must add `auth_exchange_attempts: 1`, or end with `..Default::default()`.
* **ffi:** C programs can change the exit node (`ts_set_exit_node`, `ts_set_exit_node_id`), ask for
  a suggested one (`ts_suggest_exit_node`), log out (`ts_logout`), set the whole Serve
  configuration (`ts_set_serve_config`) and follow the device's state (`ts_watch_ipn_bus`,
  `ts_ipn_bus_next`, `ts_ipn_bus_close`).
* **python:** `Device.listen_funnel` returns a `FunnelListener` with `accept` and `close`. It
  returned `None` and stopped listening at once, so no connection ever reached the program. Keep
  the returned object for as long as the program should listen.
* **runtime:** With the runtime's default C2N state adapter, c2n `/debug/component-logging`
  answers with an error for every component, because the embedder owns the log filter.
* **control,runtime:** Serve the c2n `/debug/prefs`, `/debug/component-logging`, `/debug/netmap`,
  and `/debug/health` routes through a new `ts_control::C2nState` trait installed on
  `Config::c2n_state` by `ts_runtime::Runtime::spawn`, with private keys and `log-upload-auth` redacted.
* **control:** The control-to-node routes match the percent-decoded path, so a request
  for `/%65cho` reaches `/echo`. A request whose path has a bad escape gets no answer. The LocalAPI
  proxy passes on a target whose path is still escaped.
* **runtime:** `Device::derp_map` answers from the cached netmap after a cold start, also while the
  node still waits for control. The home region choice uses the cached region scores from the first
  measurement. `ts_control::NetmapCache::load_derp_map` reads the cached map. **Breaking:** the
  runtime message `control_runner::CurrentDerpMap` is gone; use `Runtime::derp_map`.
* **runtime:** A `CallMeMaybe` is now sent with each round of discovery pings instead of on
  its own 5 second timer. A peer with nothing to ping no longer gets one, a slow direct path gets one
  a minute to look for a better path, and a node that knows no public address of its own still
  sends its local ones. The pings sent after a network change count as a round too. New: `MagicSock::send_pings_and_report`.
* **runtime:** When the direct path to a peer lapses while traffic is flowing, the next packet starts
  path discovery at once instead of waiting for the pinger.
* **dataplane:** A packet capture no longer shows inbound packets that the source address check
  refuses, or keepalives. It shows each packet without the sender's padding.
* **control:** `CertIssuer::owns` (default: every domain) lets a renewal loop skip domains its
  issuer cannot issue. Two runtimes that share one `CertCache` now each renew only the domains
  in their own `CertDomains`, with their own keys; before, either loop could renew the other's
  domains and fail. A registration or a due handshake now wakes every loop on the cache, so the
  owning loop never misses the wake, and a wildcard belongs to a node only while control grants
  it `dns-subdomain-resolve`.
  `CertCache::get_or_issue` now refuses a name its issuer does not own with the new
  `CertError::NotCertDomain`, before it reads the cache, and both it and a background renewal
  check ownership again right after waiting for the domain lock, so a capability control
  revokes during the wait stops the issuance.
* **control:** BREAKING: `CertError` has a new variant, `CertError::NotCertDomain(String)`, and
  the enum is exhaustive. A caller that matches every `CertError` variant needs a new arm, for
  example `CertError::NotCertDomain(name) => ...`, or a wildcard arm.
* **device,health,tsnet:** `Device::watch_client_version` gives the version control offers this node
  (`ClientVersion`). The engine decoded it and dropped it. With
  `Config::auto_update_check` on, `Status::client_version` and the LocalAPI `/status` body have it
  too, and the health state raises the `update-available` or `security-update-available` warning.
  The warning shows at most 64 characters of the version, and only visible ASCII ones.
  **Breaking:** a `Status` literal that lists every field must add `client_version`, and a
  `ts_control::Sideband` literal must add its receiver.
* **control:** A `ClientVersion` with an escape in `LatestVersion`, or with a `NotifyURL` that is no
  URL, no longer makes the node refuse the whole map response. **Breaking:** in
  `ts_control_serde::ClientVersion`, `latest_version` is now a `Cow<str>` and `notify_url` an
  `Option<Cow<str>>`.
* **control:** The client now answers every ping control sends. A liveness ping
  with no types gets a `HEAD` to its URL. A disco, TSMP, ICMP or PeerAPI ping runs through the
  new `Config::pinger` hook (`ts_control::Pinger`), and its `PingResponse` is posted back. A
  ping whose URL repeats the last one is dropped.
  `ts_control::Config` has a new `pinger` field; a struct literal needs `pinger: None` or
  `..Default::default()`. `ts_control_serde::PingResponse` is now a struct with the `tailcfg.PingResponse` fields instead of a unit struct.
* **control:** Connect to an `https` control server over TLS 1.3 offering the
  post-quantum `X25519MLKEM768` key exchange and P-384. If that fails or takes
  over 500 ms, the client also tries the previous TLS settings. Set `TS_DISABLE_NOISE_PQ_HTTPS=1` to
  turn it off.
* **control:** Take the clock offset to control from the time a response arrives, not from after a
  pause that the response asks for. The offset could be wrong by up to five minutes, so expired
  peers stayed usable for that long.
* **runtime:** Raise the advertised capability version from 125 to 152. Peers at 152
  or later now use hybrid WireGuard handshakes (X25519 and ML-KEM-768) by default.
  Older peers, peers with unknown capabilities and peers with the
  `disable-hybrid-handshakes` attribute keep using classic WireGuard.
  Control can also send the stable tailnet ID (148) and enable netmap caching (149).
* **runtime:** A handshake retry whose direct path has just lapsed goes over DERP also when the peer
  got its DERP route only after the retry was routed. It was dropped, so the handshake waited for the
  next retry.
* **runtime:** After a failed dial or a lost connection, a DERP region that is not home now redials
  with backoff until a minute has passed since the last send through it. It used to wait
  for the next packet, and until then a peer whose home is that region could not reach this node.
  Received packets no longer hold such a connection open; only sends do. A loss of the network ends
  the redials, and no DERP region is dialed until the network is back.
* **runtime:** A new packet for a DERP region that is waiting to redial ends the wait, at most twice a
  second. A connection that is lost right after its handshake is redialed no faster than that.
* **runtime:** While a DERP region cannot send, it queues the newest 32 packets. The queue
  had no limit, so a busy sender to a region that could not be dialed used more and more memory. New:
  `ts_dataplane::drop_oldest` and `DataPlane::new_drop_oldest_underlay_transport`.
* **device:** `Device::host_info` returns the host facts the node advertises to control in every
  register and map request. The
  facade re-exports `HostInfoData` and `EnvType`; `ts_control` also exports `PACKAGE_TSNET`.
* **device:** New read-only accessors for the LocalAPI verbs a daemon serves:
  `Device::watch_health` (a watch channel that changes on every health change, including a
  warning that turns visible when its delay ends),
  `Device::user_profile`, `Device::derp_map` (every region and node field) and, with the `acme` feature, `Device::cert_status`.
  The facade now re-exports `UserId`, `FoldedDerpMap` and its field types, and `TlsCertInfo`.
* **device:** Call `Device::start_login_interactive()` to start or resume a login
  without tearing down the tunnel. `Device::login(flags)` always starts a new
  goal. Both return a watch for that login's progress. Continue persisting
  accepted keys through `Device::watch_key_state()`.
* **device:** new `Device::stop` and `Device::stopped`, which work on a shared `&Device`. `stop` ends
  the node also while other callers hold it: it drops a registration in progress and every request to
  control, gives waiting calls an error, and frees the state directory for a new device. `stopped`
  waits for the end with a limit. When it returns `true`, the sockets are closed too, so a new device
  can bind the same ports.
* **device:** a peer lookup before the first netmap is refused while 1024 others wait, and a request
  to control ends when its caller stops waiting for it.
* **netstack:** A TCP dial right after the device reports `Running` waits until the node's address is
  set. Before, it failed now and then with a missing-socket error.
* **tailscale:** Fix four dial-by-name DNS edge cases: select IPv6 for `Family::Any` on IPv6-only nodes, use a truncation-aware internal DNS query so >512-byte replies do not fail with `TC`, stop search expansion when MagicDNS keeps the original name local, and bind extracted A/AAAA records to the question name or its CNAME chain.
* **tailscale:** TCP and UDP dials now resolve extra records, search names and split DNS
  through tailnet DNS after a peer lookup misses. They never use the host resolver.
* **runtime:** Traffic moves from DERP to a direct or peer-relay path as soon as the path is
  confirmed. Before, it stayed on DERP for up to 2 seconds more.
* **dns:** Retain encrypted DNS resolvers (`https://`, `http://`, and `tls://`) in `ts_control::DnsConfig` and forward DNS-over-HTTPS upstreams in `ts_runtime` (with a table of public resolvers, per-route overlay/host dialing including IPv6 targets, independent per-resolver racing with 500/700 ms upgraded-UDP delays and a 10 s query deadline, UDP relay capping, exit-node split-DNS filtering, and explicit `tls://` rejection). An `http://` upstream is only dialed over the tailnet, and no encrypted upstream is dialed over the host network while an exit node is configured, also when the exit node is not found. The one exception is an `https://` server on the local network with LAN access on.
  Breaking API changes for callers of `ts_control`:
  - `ResolverTransport` gained three new variants (`Doh { url, bootstrap_resolution }`, `Http(String)`, and `Dot { url, bootstrap_resolution }`). Update exhaustive `match` arms on `ResolverTransport` to handle them.
  - `DnsResolver::udp_addr()` now returns `Option<SocketAddr>` instead of `SocketAddr`, returning `None` for non-UDP transports. Update callers to match on `Some(addr)` or use `.filter_map(DnsResolver::udp_addr)`.
* **runtime:** A DNS server that answers `SERVFAIL` or `REFUSED` over UDP no longer holds up the
  query. MagicDNS takes that answer as the server's result and asks the next server at once.
  Before, it also asked the same server over TCP and waited for the result.
* **magicsock:** A node with `enable_ipv6` now reaches IPv4 peers over UDP on macOS and Windows.
  Its IPv6 socket refused plain IPv4 addresses, so discovery, WireGuard, peer relays and STUN all
  failed for IPv4 and the traffic stayed on DERP. On every platform, such a node now also accepts
  data that arrives through a peer relay over IPv4.
* **elixir:** TCP and UDP `recv` return the payload as a binary, `Tailscale.Tcp.Stream.send` takes one, and the keys of a `Tailscale.Keystate` are binaries, as their types always said.
  They were lists of integers, and sending a binary over TCP raised `ArgumentError`. **Breaking** for code that worked around it: a list is still accepted, but results are binaries now.
* `ts_elixir`: expose WireGuard peer states and the IPN bus (`Tailscale.IpnBus`,
  `Tailscale.PeerState`, `Tailscale.watch_ipn_bus/3`), traffic and handshake counters (in the nodes
  of `Tailscale.status/1`, and `Tailscale.engine_status/1`), `last_seen` in every
  `Tailscale.StatusNode`, control-offered client versions (`Tailscale.client_version/1`,
  `Tailscale.ClientVersionWatcher`), and typed pings (`Tailscale.ping_typed/4`,
  `Tailscale.PingResult`). `Tailscale.connect(auto_update_check: true)` puts the offered version in
  `Tailscale.Status.client_version`. A process that waits for an event holds no thread of the VM.
* **elixir:** The other calls that can wait for long hold no thread of the VM either: `send` on a TCP
  or a Funnel stream while the other side does not read, `Tailscale.Funnel.Stream.close` behind such a
  `send`, a Taildrop send, `get_certificate`, `listen_tls`, and every address, peer, connect, bind and
  listen call that waits for the first network map. Ten of them at once used to stop the VM, file
  access included. When a process is killed in such a call, the call now ends with it: a Taildrop
  transfer stops, and a stream has at most the start of the message, once. An empty `send` on a TCP
  stream returns `{:ok, 0}` instead of waiting forever.
* **elixir:** The package compiles again. It still asked for the native crate by the name it had before the crates were renamed.
* **elixir:** `Tailscale.listen_funnel` and `Tailscale.listen_service` return the listener, and new `Tailscale.Funnel.Listener` and `Tailscale.Funnel.Stream` modules accept and serve Funnel connections.
  The binding dropped the listener at once and answered `{:ok, :ok}`, so no connection ever reached the program. **Breaking** for code that matched `{:ok, :ok}`.
  The binding now contains the ACME client (feature `acme`), so `listen_funnel`, `listen_tls` and `get_certificate` can obtain the node's certificate. They always failed before.
  A TCP, Funnel or Service listener keeps its device running until it is garbage-collected.
* **elixir:** A port outside 0..65535 is refused. It was cut to its low 16 bits before, so port 65979
  listened on, connected to or sent to port 443 without an error. Listen, connect, bind and UDP send
  calls, and the `forward_tcp_ports` and `forward_udp_ports` options, now raise `ArgumentError`, as
  they do for a port that is not a number. `listen_tls`, `listen_funnel`, `listen_service` and `whois`
  return the `{:error, reason}` of a wrong argument. An address tuple with a number that does not fit,
  such as `{356, 64, 0, 2}`, is now an invalid address instead of another one.
* **elixir:** A process that waits in `Tailscale.Tcp.Listener.accept`, `Tailscale.Tcp.Stream.recv`,
  `Tailscale.Udp.recv`, `Tailscale.Funnel.Listener.accept` or `Tailscale.Funnel.Stream.recv` holds no
  thread of the VM. Ten waiting processes used to stop the VM, file access included. A process that
  is killed while it waits loses no data, datagram or connection: the next call gets it. The five
  functions take an optional timeout in milliseconds and then return `{:error, :timeout}`. Without
  one they wait without a limit, as before.
* **elixir:** A socket or stream keeps its device running, as a listener does.
* **device,tunnel:** `Device::engine_status` gives the counters of `ipn.EngineStatus`: bytes
  received and sent, the peers a WireGuard handshake completed with, and the number of live DERP
  connections. `StatusNode` and the LocalAPI `/status` body have the same counts per peer
  (`rx_bytes`, `tx_bytes`, `last_handshake`) and `in_engine`. The numbers follow wireguard-go: they
  start again when a peer is removed, changes its node key, or gets no new keys for 540 s. After that
  time the tunnel also drops the peer's expired keys and queued packets. When two peers have one node
  key, only the one that has the tunnel gets the counts, and the `/status` body lists that one.
  **Breaking:** a `StatusNode` literal must add the four fields, and a `match` on `ts_tunnel::Event`
  needs a wildcard arm.
- **dns:** *security:* after a switch from one exit node to another, a DNS query for the new exit node's resolver waits up to 5 seconds until the packet routes of the new one are installed, then fails. Before, it could go out through the previous exit node. A query under way ends when the installed routes send it to another peer than the DNS settings name. A small gap stays: another peer can still get a packet that leaves between a change of the routes and its report, or that was already queued.
- **dns:** *security:* a DNS query that waits or is under way now ends as soon as the same question would no longer go to that server over that network and through that peer, because the exit node, a route, the tailnet's DNS settings or a preference changed. Before, a query planned before the change could still go out over the host's own network or to the resolver of the previous exit node. After a logout nothing is forwarded until the next session has a netmap.
- **dns:** with LAN access on, plain DNS and `https://` go directly to a DNS server on a subnet of this host's interfaces while an exit node is selected. In TUN mode a tailnet route with a longer prefix comes first, in userspace mode any tailnet route that covers the server.
- **dns:** while an exit node that proxies DNS is in use, resolvers that are not marked for use with an exit node stay unused, even if the proxy cannot be reached.
- **dns:** in TUN mode the host uses MagicDNS as its only resolver while an exit node is selected and there is a DNS proxy, a global resolver or a fallback resolver to use, reachable or not. Before, it could go back to its own resolver when the exit node was gone. The host's DNS settings now change in one step with the peers of the same netmap. If the selected peer is missing and the tailnet has no resolver at all, the host keeps its own resolver. A logout removes the DNS settings from the host, also when the tailnet had no peer.
- **dns:** MagicDNS uses the resolvers that control lists for a WireGuard-only exit node. They come after the tailnet's global resolvers and before its fallback resolvers.
- **dns:** `query_dns` no longer holds up the DNS settings of a new netmap while it waits for a resolver. At most 512 of these queries run at a time, and one more is answered with SERVFAIL.
* **runtime:** An expired node with a retained auth key now starts one automatic login
  after withdrawal. Removal never triggers it. Unlocking an expired node no longer
  needs another map. Set `reauth_on_expiry` to `false` to opt out.
* `ts_ffi`: expose WireGuard peer states (`TS_NOTIFY_PEER_WIREGUARD_STATE` and `peer_state`), the
  status with traffic and handshake counters (`ts_status_json`, `ts_engine_status`),
  control-offered client versions (`ts_client_version`, `ts_watch_client_version`,
  `ts_client_version_next`, `ts_client_version_close`), and typed pings (`ts_ping_typed`).
  `ts_config` has a new last field, `auto_update_check`, and `ts_set_auto_update_check` changes it
  later. The struct keeps its size, and the field takes a byte that was padding: rebuild C programs
  with the new header, so that the byte is set.
* **ffi:** C programs can run the Tailscale SSH server with `ts_listen_ssh` and stop it with `ts_ssh_close`.
  Both are left out on Windows, which has no login shells to serve.
* **runtime:** `file_targets` lists a peer owned by another user only when the packet filter
  grants it the `https://tailscale.com/cap/file-sharing-target` peer capability, from any of
  its addresses. It used to read a node attribute control never sets
  for this, so such peers were missing. `Node::is_file_sharing_target` is deprecated.
* **runtime:** `file_targets` now leaves out peers whose Hostinfo OS is `tvOS`: an Apple TV cannot receive files.
* **runtime:** *breaking:* the node answers while its first registration is in progress. Before,
  every call that asks the control runner waited until control had authorized the node, possibly for
  ever. `Device::watch_ipn_bus` now shows the state and the login URL at once. `set_hostname`, the
  advertised routes and the other setters are stored and go into the next register request. Reads
  such as the DNS configuration, the netcheck report, the certificate domains, the Tailnet Lock log
  and the file targets answer with what is known.
* **runtime:** *breaking:* `Device::status` answers at once in every state. Before the first netmap
  it has no self node and no peers, except those of a cached netmap that the node started from.
* **runtime:** *breaking:* `Device::ipv4_addr`, `Device::ipv6_addr` and `Device::self_node` fail with
  the new `Error::NotConnected` when no netmap can come: the node needs a login or an approval, or
  its registration keeps failing. They still wait while the node comes up.
* **runtime:** *breaking:* when control refuses the registration for good, `whois`, `peer_by_name`,
  `peer_by_tailnet_ip`, `peers_with_route`, `direct_path` and a dial by name end with
  `Error::NotConnected` instead of waiting for a first netmap. The new
  `ts_runtime::ErrorKind::RegistrationRefused` names that reason. A node that started from a cached
  netmap still answers from it.
* **runtime:** the reason of such a refusal stays in `DeviceState::Failed` through later network and
  HTTP errors, until control gives another answer, a logout or a new login. The retries go on.
* **runtime:** a failed follow-up request no longer hides the login URL behind
  `DeviceState::Failed`.
* **runtime:** a logout during the first registration ends it. The state is `DeviceState::Failed` with
  the new, permanent `RegistrationError::LoggedOut`, and every call that waited for the registration
  returns, `Device::wait_until_running` without a limit included.
* **runtime:** *breaking:* the hidden `ControlRunnerError::LoggedOut` is gone. The control runner no
  longer stops at such a logout.
* **control:** the first registration tells an expired key and a demand for a new signature from
  success. This includes a key that expires while a person logs in: the old login URL goes away. The
  node reports `RegistrationError::KeyExpired` or `RegistrationError::AuthRejected` and
  does not come up on a key that control refuses.
* **control:** a login URL that control has used up is withdrawn at once, with the new
  `AuthKind::UrlGone`. Before, the URL stayed on show while the node could not register again.
* **control:** the login URL is no longer in any log line or error text, `DeviceState::NeedsLogin` and
  `Error::MachineNotAuthorized` included. The typed URL is still there for a user interface. A login
  URL or an auth key that control quotes in an answer is removed from the message, and logs leave
  out control's own text. The user name and password of a control URL are not logged either.
* **control:** the first retry of a registration comes after about 10 milliseconds and the
  waits grow to between 15 and 45 seconds.
* **control:** `AsyncControlClient::check_auth` and `start_registered` report an expired key and a
  demand for a new signature as errors too.
* **forwarder:** When the engine loses the first packet of a forwarded connection before its
  listener is up, the peer's next attempt starts over. Before, every retry was ignored for up to 30
  seconds.
* **netcheck:** Added a full netcheck `Report` (`ts_netcheck::Report`,
  re-exported as `FullNetcheckReport`) with IPv4 and IPv6 STUN probing,
  `MappingVariesByDestIP`, `OSHasIPv6`, port-mapping flags (`UPnP`/`PMP`/`PCP`),
  per-family region latencies, global reflexive endpoints, captive portal
  detection, and optional probe socket `--bind-address` / `--bind-port`
  (`ProbeBindConfig`). Added `Device::last_netcheck_report()`,
  `Device::run_netcheck(config)`, and `Device::prefer_ipv6()` (plus live
  `Env::prefer_ipv6()`). ICMP is not probed yet, so `icmpv4` is always `false`.
* **control / runtime:** Push `HostInfo.IngressEnabled` updates immediately when Funnel starts or stops.
  Added `ControlHandle::set_ingress_enabled`, `Runtime::control_handle`, and `FunnelManager::advertise_with_control`, and wired `Device::listen_funnel` to notify control on start and withdrawal so control stops routing public Funnel traffic without waiting for the next full update.
* **funnel:** `Device::listen_funnel` can listen on several Funnel ports at the same time.
  Each public connection goes to the listener of the exact `host:port` the client hit, so `cfg.name` must be the node's own name.
  **Breaking:** a second call for a port whose listener is open, or still being set up, fails with `FunnelError::Listen`; it used to replace the first listener, whatever its port. Drop the receiver first.
  **Breaking** in `geiserx_ts_runtime`: `FunnelIngressSlot` maps `host:port` targets to sinks, `FunnelManager::advertise` and `FunnelManager::advertise_with_control` take the target, and `FunnelSlot::reserve` with `FunnelReservation::listen` replaces `FunnelSlot::listen`.
* **funnel:** `Device::listen_funnel` without `funnel_only` now also listens on the tailnet. Tailnet connections arrive TLS-terminated over the same receiver, with
  `target` set to the local overlay address and `src` to the peer. Set `funnel_only` to keep the
  old public-only behaviour. A port already held by another listener now fails with the new
  `FunnelError::Listen` variant; add an arm for it if you match `FunnelError` exhaustively.
  A client has 30 seconds for its TLS handshake, and at most 256 connections are in a handshake or
  wait to be accepted at once; further ones queue.
* **portmapper:** On Linux, an interface whose name is not UTF-8 no longer stops the search for the
  gateway, so port mapping works on hosts that have one.
* **runtime:** A packet filter, DNS or router failure that comes back after a recovery now reports
  its own start time in `UnhealthyState::broken_since`, also when nothing read the health state in
  between. The same goes for `not-in-map-poll` when the client reconnected and lost control again.
* **netcheck:** A lost probe answer no longer moves the home DERP region while its connection still delivers frames, and the netcheck report names the region that is kept.
  `ts_netcheck::NetcheckClient::set_last_derp_activity` takes the time of the last frame.
* **runtime:** In TUN mode with split DNS, the host now resolves the tailnet's custom DNS records
  whose names are outside its split-DNS domains, as `tailscaled` does. Before, the host sent those
  names to its own resolvers, which do not know them. MagicDNS now answers for such a record's whole
  zone: a type without a record gets an empty answer, and an unknown name below it does not exist.
* **runtime:** Custom DNS records, split-DNS routes, global resolvers and the full names of nodes now
  work when the tailnet has MagicDNS off, as in `tailscaled`. Before, the engine refused every query
  and left the host's DNS alone.
* **runtime:** MagicDNS now uses the tailnet's global resolvers before its fallback resolvers, and the
  fallback resolvers only with an exit node selected, as `tailscaled` does. In TUN mode, global
  resolvers that the node cannot reach through the tailnet are a health warning, and the host keeps
  its own resolver.
* **runtime:** MagicDNS answers every query type for a name that has an address in the tailnet, and
  never sends such a name to an upstream resolver. A query of type `ANY` gets the address.
* **host-net, runtime:** On Linux and macOS, a TUN node with an IPv6 address now registers
  `fd7a:115c:a1e0::53` with the OS next to `100.100.100.100`. Control can turn this off
  with the `force-register-magicdns-ipv4-only` attribute.
  * **Breaking:** `ts_host_net::HostDns::nameservers` is now a `Vec<IpAddr>`. Add `.into()` to an
    `Ipv4Addr`.
* **host_net:** `HostDns` has a new `search_domains` field, and `match_domains` now holds only
  routing-only suffixes. Set search domains in `search_domains`; a struct literal must add the
  field (or use `..Default::default()`). On Linux a match domain is installed routing-only
  (`~domain`), so split-DNS suffixes no longer expand bare names. With MagicDNS on, the runtime
  also routes the MagicDNS suffix and the tailnet reverse zones (`64.100.in-addr.arpa` to
  `127.100.in-addr.arpa`, `0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa`) to MagicDNS. `HostDns::is_withdrawal`
  and `tailnet_reverse_zones` are new.
* **control:** Detect Linux cloud providers from DMI sysfs (`aws`, `gcp`, `digitalocean`, `hetzner`) in `HostInfoData::cloud` and forward `Distro`, `DistroVersion`, `DistroCodeName`, `Container`, `Env` and `Cloud` in registration and logout `HostInfo` as well as map requests.
  Also use the `PRETTY_NAME` and `/etc/centos-release` fallbacks when `/etc/os-release` omits `VERSION_ID`.
* **control,ssh:** Add `MapRequestBuilder::ssh_host_keys` (`HostInfo.sshHostKeys`) and `tailscale::ssh::host_key_public_strings` to extract trimmed OpenSSH public key strings from `russh::server::Config` in the authorized-keys format, without the key comments.
* **control, derp:** a control server or a DERP server with an IPv6 address in its URL, such as
  `https://[2001:db8::1]`, is reached over TLS. Before, the connection failed before the handshake,
  because the brackets of the URL went into the TLS server name.
* **runtime:** Security: a peer that control marks as jailed can no longer open connections to this
  node or through it. Until now the node ignored the mark, and only the tailnet's rules decided.
  * This is a packet filter, not complete isolation. The peer can still answer what this node opens
    to it, also as an exit node. Answers over UDP and SCTP are matched by address and port, and are
    not tied to one peer yet ([#954](https://github.com/GeiserX/tailscale-rs/issues/954)).
  * This covers IPv4 and IPv6, in netstack and TUN mode, for listeners, Serve, SSH, the PeerAPI,
    subnet routes, exit-node traffic and pings.
* **runtime:** Set `Config::linux_netfilter` for Linux TUN mode or update
  it live with `Device::set_linux_netfilter`. Add `linux_netfilter: Default::default()`
  to exhaustive config literals to keep firewall management off.
* **host networking:** Linux TUN routes can install netfilter chains, subnet
  masquerading and stateful forwarding rules. Add `netfilter: Default::default()`
  to exhaustive `HostRoutes` literals to keep firewall management off.
* **tsnet:** The LocalAPI finds its route also when the request's path is percent-encoded, and
  answers a path with a bad escape with 400.
* **control:** A logout now names the old node key (`OldNodeKey`) while a node-key rotation is waiting for approval.
* **host_net:** Two TUN nodes on one Mac no longer remove each other's DNS settings. Every resolver
  file and `scutil` key now names the interface of its node, and a node removes only its own and
  those of nodes that no longer run. A node that runs holds a lock in `/var/run/tailscale-rs`. When
  both want the same domain, the first one keeps it. The search domains file is now
  `utunN.search.tailscale`. A node that stops waits up to 30 seconds for a change by another process,
  on a thread of its own, and `Device::shutdown` waits for that within its timeout. The new
  `tailscale::clean_up_dns` (feature `tun`) removes what a crashed node left. An older version on the
  same Mac still removes these settings, and loses its own, so update all nodes on a Mac together.
* **host_net:** On macOS, split DNS now writes one file per match domain in `/etc/resolver`, so the tailnet reverse zones work next to any number of domains. Before, a list of more
  than 99 domains lost them. A file in that directory that this crate did not write is never
  changed, so a domain with an administrator's file keeps that resolver. A search domain only
  expands bare names on macOS now. List it in `HostDns::match_domains` too if MagicDNS must answer
  it. The new `clean_up_dns` removes what a crashed process left, and the runtime calls it when a
  TUN node starts. Stop the node cleanly before you go back to an older version: an older version
  does not remove these files. If one is left, delete the files in `/etc/resolver` whose first line
  starts with `# Added by tailscale-rs`.
* **host_net:** `HostDns` accepts domains with an underscore, such as `_msdcs.corp.example`. The
  runtime now skips an invalid domain from control, reports it as a DNS health warning and applies
  the others. Before, one invalid domain left the host without the new DNS settings. The new
  `HostDns::drop_invalid_domains` does the same for direct callers.
* **build:** The C, Python and Elixir libraries built on macOS with the macOS 27 SDK load again. macOS
  could refuse them with "mis-aligned LINKEDIT string pool". The fault is in the strip step of Rust
  before 1.98, so a build from this repository no longer strips on macOS and its libraries are about
  40% larger. Run `strip -x` on a library to make it small. If you set `RUSTFLAGS`, add `-C strip=none` to
  it, because it replaces the setting in `.cargo/config.toml`. The published C library for macOS was
  not affected and stays small.
* **host-net:** When a second node in TUN mode starts on a Mac, the error now says that another
  Tailscale node probably has the route. It used to show only the failed `route` command.
* **runtime:** MagicDNS has a new rule for the AAAA records of tailnet nodes. A node that also has
  an IPv4 address has an AAAA record only when control sets the `magicdns-aaaa` attribute on this
  node; a node with only IPv6 always has one. In TUN mode this no longer needs `enable_ipv6`.
  * **Breaking:** In netstack mode with `enable_ipv6`, lookups that got both addresses before now get
    the IPv4 address only, until the attribute is set.
* **runtime:** MagicDNS answers reverse lookups (`PTR`) for tailnet IPv6 addresses with the name of
  the node. The address of a DNS record from control gets the name of that record. A reverse name in
  the tailnet ranges, IPv4 or IPv6, never goes to another DNS server, whatever the query type. This
  includes incomplete names and names of a whole range. Reverse names of other IPv6 addresses now go
  to the configured DNS servers. Before, they were `NXDOMAIN`.
* **dataplane:** A packet to a peer that is larger than wireguard-go encrypts on the platform is
  dropped: 1976 bytes on Windows, 2160 on Android, 1660 on iOS and 65495 elsewhere.
* **netcheck:** A running node now sends its STUN probes from the socket that carries
  WireGuard, so the reported NAT mapping is the one peers see. A report with a bind
  address or port still uses its own socket. Add `NetcheckClient::with_probe_socket`,
  `ProbeSocket`, `ProbeReply` and `ProbeBindConfig::is_explicit`.
* **magicsock:** Add `MagicSock::send_netcheck_probe`, `MagicSock::socket_replaced` and
  `NetcheckReply`. `MagicSock::socket_generation` is 0 while no socket is bound.
* **host networking:** A Linux TUN node that starts after a crash now takes over the
  `ts-*` netfilter chains the earlier process left, instead of failing because they
  exist. Each table changes in one step, so the old rules and the new ones are never
  active together. Our hooks carry the comment `ts-host-net`, and a rule without it is
  never removed.
* **host networking:** Turning netfilter off, or shutting down, now removes our hooks
  even when a rule of the administrator still jumps to one of the `ts-*` chains. Only
  that chain stays, and it is empty.
* **health:** A host whose network links are all down now reports the `network-status`
  warning ("Network down", visible after 5 seconds). While it is raised, the
  `not-in-map-poll` and `dns-set-os-config-failed` warnings that depend on it stay hidden.
  `HealthTracker::set_any_interface_up` and the `NETWORK_STATUS` warnable are new.
* **router:** Packets to one peer leave in the order they were written, also when they have
  different destinations behind a subnet router or an exit node.
* **tailscale:** `connect_by_name`, loopback SOCKS5 and `TailnetConnector` can reach
  IPv6-only peers when IPv6 is enabled and the local node has an IPv6 address.
* **packetfilter:** `SrcIp::NodeCap` now holds a `Cow<'a, str>` instead of `&'a str`, so a
  capability source written with JSON escapes is kept. Before, it was skipped.
  Build one with `SrcIp::from_cap("...")`; match it as before and use `&*cap` where a `&str` is
  needed.
* **dataplane:** Security: what a program sends to its node's own tailnet address no longer goes to
  the exit node, or to a peer whose accepted subnet route covers that address.
* **magicsock:** The `peer-mtu-enable` node attribute is now honoured, and so is
  `TS_DEBUG_ENABLE_PMTUD`, which overrides it. While on (Linux and macOS), the UDP socket sets the
  don't-fragment bit and discovery pings go out in six sizes from 1280 to 9000 bytes. The
  result is reported in the `magicsock_*_peer_mtu_*` metrics; packet sizes in the tunnel do not
  change. While on, larger receive buffers let this node answer every size, and a packet that is too
  large for a direct or peer relay path goes over DERP. It is off by default. New:
  `MagicSock::set_peer_mtu`, `MagicSock::peer_mtu_enabled` and `Node::peer_mtu_enable`.
* **magicsock, runtime:** Two nodes behind hard NAT now use a peer relay. When a peer has no
  trusted direct path and a tailnet peer holds the `tailscale.com/cap/relay-target` capability on
  this node, the node asks that relay server for an endpoint over DERP, tells the peer with a
  `CallMeMaybeVia` and runs the bind handshake itself. The
  `disable-relay-client` and `only-tcp-443` node attributes turn this off.
  New API: `MagicSock::set_relay_servers`, `relay_discovery`, `take_relay_outbox`,
  `relay_outbox_ready`, `ts_magicsock::RelayServer`, `seal_allocate_request` and
  `seal_allocate_response`.
* **relay:** This node can now be a peer relay. Set
  `Config::relay_server_port`, and `Config::relay_server_static_endpoints` for fixed addresses, or
  change them live with `Device::set_relay_server_port` and
  `Device::set_relay_server_static_endpoints`. The relay is off by default, and only peers that
  hold `tailscale.com/cap/relay` can use it. `Device::peer_relay_server_status` lists its sessions.
  Add `relay_server_port: None` and `relay_server_static_endpoints: Vec::new()` to exhaustive
  config literals to keep it off.
* **ipn,tunnel:** An IPN bus watcher can follow the WireGuard session state of each peer: `none`,
  `handshake`, `established` or `expired`, with the time it began. Ask for it with
  `NotifyWatchOpt::PEER_WIREGUARD_STATE` and read it in
  `Notify::peer_state`.
* **tunnel:** Idle peers no longer send WireGuard persistent keepalives every 25 seconds
  by default. This reduces idle traffic and lets unused NAT mappings expire. To keep
  the previous interval, set `Config::persistent_keepalive_interval` to
  `Some(std::time::Duration::from_secs(25))`. An enabled keepalive now starts a
  handshake if the session has expired. Reactive keepalives remain enabled.
* **magicsock, runtime, device:** Disco pings now fall back to DERP when a peer has no trusted
  direct path, and report
  `derp_region_id` and `derp_region_code` when DERP answers. Added `Runtime::ping`,
  `Device::ping_typed`, and re-exported `PingResult` and `PingType` so embedders can invoke any
  ping type (`Disco`, `Tsmp`, `Icmp`, `PeerApi`).
* **dataplane, runtime, device:** ICMP pings now inject raw ICMPv4/ICMPv6 echo requests
  directly into the dataplane and match echo replies via `DataPlane::icmp_echo_response_hook`
  with drop-guarded waiters. Both control ICMP pings and `Device::ping` now
  work in TUN mode as well as userspace netstack mode, and over IPv6 as well as IPv4.
* **runtime:** PeerAPI pings now work in TUN mode by binding the TCP socket strictly to the
  active TUN interface (`IP_BOUND_IF` on macOS, `SO_BINDTODEVICE` on Linux) and failing closed
  when no TUN interface is active or binding is unavailable, so requests can never leave the
  tailnet over a host route. PeerAPI pings to an IPv6 target of a peer with an IPv4 PeerAPI
  endpoint now dial that IPv4 endpoint.
* **runtime, control:** `PingResult` has a new field, `peer_api_url`: the URL a PeerAPI ping
  reached. It is empty for other pings and for a ping that failed. A struct
  literal of `PingResult` needs the field or `..Default::default()`.
* **device:** `Device::ping` and `Device::ping_typed` now say why a ping failed. Before, `ping`
  reported almost every failure as a timeout; only a missing IPv6 address had its own reason. `PingError` has the new reasons `NoMatchingPeer`, `NoPath`,
  `NotRunning`, `Cancelled` and `Other`.
  **Breaking:** `ping_typed` returns `PingError` instead of a `String`. Call `to_string()` on it to
  get the text. `PingError` is now `#[non_exhaustive]`, and its `Net` variant is gone.
  The same holds for `Runtime::ping` in `ts_runtime`. A `netcore::Error` no longer converts into a
  `PingError`: wrap its text in `PingError::Other`.
* **runtime:** Pings to addresses behind a subnet router or active exit node now resolve to
  the routing peer through the live outbound route table, instead of answering "no matching peer". Tailscale service addresses (`100.100.100.100`,
  `fd7a:115c:a1e0::53`) stay unrouted, and PeerAPI pings continue to require a direct tailnet
  peer IP.
* **dataplane, runtime:** Added end-to-end TSMP ping support (IPv4 and IPv6). Inbound TSMP pings
  that pass source attribution, inbound destination routing, and the packet filter's pre-rules
  are answered with a single TSMP pong carrying this node's PeerAPI port (IPv4) or 0 (IPv6);
  outbound TSMP pings are injected into the dataplane and matched to their pongs with
  drop-guarded waiters.
* **portmapper:** Check UPnP-IGD with the one-shot probe: `exit_node --portmap-probe
  --portmap-proto upnp` (`ProbeOptions::upnp`) finds the router, maps a test port, can hold it,
  and deletes it. It exits with an error when the router did not confirm that a rule is gone, or when the lease ended before the hold. It
  cannot see a rule that the router installs after the last check, and such a rule can stay.
  **Breaking:** `ProbeOptions` has the new field `upnp`.
* **portmapper:** `Client::set_upnp_enabled(false)` now aborts any in-flight UPnP create,
  ignores late UPnP probe results, withdraws any active UPnP mapping, and schedules cleanup for
  orphaned UPnP rules without bumping `generation` or disturbing in-flight NAT-PMP/PCP probes
  or mappings.
* **portmapper:** Add UPnP-IGD port mapping (SSDP discovery, root device XML parsing, and SOAP
  `AddAnyPortMapping`/`AddPortMapping`/`DeletePortMapping`), so UPnP-only routers obtain direct
  port mappings instead of falling back to DERP.
* **portmapper:** Track permanent UPnP leases (`NewLeaseDuration = 0`) and prior WAN service
  delete targets in the owned-rule ledger. Permanent rules never expire locally without a
  `DeletePortMapping`, unreachable or delete-refusing permanent rules park outside the four
  admission slots so they cannot starve future networks or protocols, expired finite targets are
  dropped and non-current targets verify ownership before deleting, cleanup runs current-first
  within a 3 s pass budget, and `DeletePortMapping` treats SOAP 714 (`NoSuchEntryInArray`) as
  already deleted.
* **portmapper:** Record unconfirmed UPnP targets before sending `AddPortMapping` or
  `AddAnyPortMapping` (distinct from confirmed targets), continue multi-device fallback after
  ambiguous create errors while retaining ownership of the earlier device's target, require a
  second absence check after 5 s before retiring an unconfirmed target, and scan
  `GetGenericPortMappingEntry` on `WANIPConnection:2` skipping confirmed ports and malformed
  rows so lost router-chosen ports are cleaned up without deleting another device's rule.
- Keep the tailnet routes that decide how a DNS server is reached with the DNS settings, instead of walking all peers for each query.
* `ts_python`: expose WireGuard peer states and the IPN bus (`watch_ipn_bus`, `IpnBusWatcher`,
  `NOTIFY_*`), traffic and handshake counters (in the nodes of `status()`, and `engine_status`),
  `last_seen` in every node, control-offered client versions (`client_version`,
  `watch_client_version`, `ClientVersionWatcher`), and typed pings (`ping_typed`).
  `connect(auto_update_check=True)` puts the offered version in `status()["client_version"]`.
* **python:** Cancelling `TcpStream.recv`, `FunnelStream.recv`, `TcpListener.accept` or
  `UdpSocket.recvfrom` no longer loses bytes, a connection or a datagram: the next call gets them.
  **`TcpStream.recv`, `TcpListener.accept` and `UdpSocket.recvfrom` now return a plain awaitable
  instead of an `asyncio.Future`,** and start when they are awaited. `FunnelStream.recv` and
  `FunnelListener.accept`, which are new, return one as well. `await`, `asyncio.wait_for`,
  `asyncio.gather` and `asyncio.ensure_future` take it as before. Wrap it in
  `asyncio.ensure_future` to call future methods such as `cancel`, to run it in the background, or
  to pass it to `asyncio.wait`.
* **control:** A register request now carries the node's `NetInfo` (home DERP region, DERP
  latencies, UDP and NAT facts), as every map request does. A
  re-register after a reconnect no longer leaves control without them. A hosted-service change
  that leaves `ServicesHash` unchanged no longer sends a Hostinfo update.
* **control:** Add `InternalErrorKind::TailnetLock` and map registration Tailnet Lock credential failures (`register::InternalErrorKind::Tka`) to it instead of `InternalErrorKind::MessageFormat`.
* **runtime:** *breaking:* an HTTP error from control during registration, such as a 500, is no
  longer reported as `RegistrationError::AuthRejected`. It is the new `RegistrationError::Control`,
  which carries the status and is not permanent. `AuthRejected` now means that control or the node
  judged the credentials. A rate limit (HTTP 429, or 503 with `Retry-After`) is not reported as an
  error: the node waits as long as control asks, as before.
* **control:** `InternalErrorKind::HttpStatus` carries the status of a failed registration. Before,
  it was `InternalErrorKind::Http`.
* **control:** the status of a failed registration is reported at once. Before, the node first read
  the body, and a body that never ended turned an HTTP 500 into an unreachable control. A rate limit still
  reads its body, for at most two seconds.
* **control:** *breaking:* a control server URL that is not `http` or `https` fails `Config::validate`,
  and so `Device::new`, with the new `ConfigError::ControlUrlUnsupported`. Before, the device started
  and reported an error that looked temporary, after its control runner had stopped.
* **runtime:** A node that starts with no network, or while control is down, now keeps
  registering with a backoff (`n²·10ms`, capped at 30 seconds) and comes up once control
  answers. Before, the first registration error that was not a login URL, an approval wait or a
  rate limit stopped the control runner for good. `DeviceState::Failed` now reports the last
  failed attempt while the runner retries; only an invalid local configuration still stops it.
  A login URL is now followed whether or not control also marks the machine authorized, a
  login URL from the session bring-up is followed like the first one, and a new login URL
  replaces the old one while a repeated one backs off, at either stage. `Runtime::logout` before
  the node comes up stops the start-up and still expires the node key at control, instead of
  waiting behind the retries.
* **magicsock:** Two addresses of one peer relay are now ranked by latency. A rival
  that is faster by 1% or less no longer replaces the working address, and IPv6 gets a small preference.
* **magicsock:** A peer that changes its disco key keeps its peer relay path. Packets go to
  the relay and over DERP until a relayed pong confirms the path again, instead of over DERP alone
  until a new relay endpoint is allocated. A direct path that carried the packets before the change
  still does so after it.
* **magicsock:** Data from a peer whose NAT mapping changed is no longer dropped. WireGuard
  data from an unknown source is decrypted, and the source is attributed to the peer it
  authenticates as. `MagicSock::subscribe_unattributed`,
  `MagicSock::learn_authenticated_source` and `DataPlane::process_unattributed` are new.
* **runtime/control:** Peers with neither a disco key nor a home DERP (unless marked WireGuard-only) no longer receive installed overlay or host routes.
  `Node::derp_region` is now populated solely from `Node.HomeDERP` / `LegacyDERPString` rather than falling back to `Hostinfo.NetInfo.PreferredDERP`, so `derp_region` can now be empty in Rust, Python, and Elixir node info and in netmap JSON when control omits `HomeDERP`.
  `Device::active_exit_node()`, `Status::active_exit_node`, and `StatusNode::exit_node` now report any selected exit node present in the netmap (even without `/0`, or while expired or unreachable).
* **device:** A route check now counts a router that answers only through DERP as reachable. Before, `Device::route_check` and `Device::route_check_probe` left it out.
* **device:** `Device::route_check` and `Device::route_check_probe` report which routers of a
  prefix that more than one peer routes this node can reach. A
  background refresh keeps the report current while control sets both
  `client-side-reachability` node attributes, or `TS_DEBUG_FORCE_CLIENT_SIDE_REACHABILITY_ROUTECHECK`
  is true.
* **runtime:** the device state changes to `Running` when the first network map has come,
  not when control accepts the registration. Until then it stays `Connecting`, so
  `Device::wait_until_running` with a time limit no longer succeeds while control sends no map.
* **tsnet:** with `TSNET_FORCE_LOGIN`, an HTTP error from control at the start no longer counts as the
  login. The login still comes when control answers.
* **tsnet:** `Server::listen_tls`, `Server::listen_funnel` and `Server::listen_service` wait until the
  node is up. `listen_tls` can again be the first call after the start: it no longer
  refuses the certificate because the network map has not come yet. While a person has to log in or
  control cannot be reached, the calls go on waiting. They end with an error when control refuses the
  login for good or the device stops. `listen_funnel` then reports the reason as
  `ListenFunnelError::Start`, not as a missing Funnel permission.
* **tsnet:** `Server::up` returns once the first network map has come, so its status has the node's
  addresses.
* **runtime:** *breaking:* before the first network map, `Device::get_certificate`,
  `Device::cert_pair`, `Device::listen_tls` and a `Device::set_serve_config` with an HTTPS port fail
  at once, instead of waiting for the registration. `Server::cert_pair`
  is the same. Call `Device::self_node`, which waits for the network map, or `Server::up` first.
* **control:** *breaking:* the reason of that refusal is the new `CertError::NoNetmap`, "the node is
  not up yet". The enum is exhaustive, so a caller that matches every variant needs a new arm.
* **device:** `Device::set_auto_update_check` changes the update-check preference on a running device, and `Device::auto_update_check` reads it.
  `Status::client_version` and the update warnings follow it at once. It could only be set in `Config` before.
* **device:** new `Device::set_network_up` for a program with its own link monitor. While it reports
  that the host has no network, the control client pauses, no DERP relay is dialed and health shows
  `network-status`. A loss reported before the node has started holds back the first dial
  too. The network counts as up until the program says otherwise. With `Config::network_monitor` on,
  the built-in monitor is the only reporter, and the call fails with
  `InternalErrorKind::NetworkMonitorActive`.
  **Breaking:** `ts_runtime::ErrorKind`, which can be matched exhaustively, has the new
  `NetworkMonitorActive`. Add an arm for it.
* **runtime:** Security: with `block_incoming` on, the node now refuses inbound connections to every
  current address, also after control changes one.
  * An address that control assigned later, or that a new VIP service brought, stayed open to the
    peers that the tailnet's rules allow, until control sent the next packet filter. This affects
    IPv4 and IPv6 in every release since v0.17.0.
  * In TUN mode without `enable_ipv6`, the node's IPv6 address was not covered at all.
* **dataplane:** Security: the exit node that this node uses can no longer send packets under this
  node's own tailnet address. Neither can a peer whose accepted subnet route covers that address.
  Until now it could open a connection that `whois` then attributed to this node itself.
  * With IPv6 on, such a peer could also use the IPv4 address of any node, written as an IPv6
    address (`::ffff:100.64.0.1`). Packets with such a source are now refused.
  * The tailnet's rules still had to allow the connection. No other peer could do this.
  * This covers IPv4 and IPv6, in netstack and TUN mode.
* **control,ssh:** Add `ts_control::SshActionClient` and `tailscale::ssh::SshActionHold` so a Tailscale SSH `holdAndDelegate` check reuses one Noise HTTP/2 connection across retries and chained hops, dropping and redialing only after a transport error.
* **ssh,control:** An SSH server running on port 22 (`serve_ssh`, `listen_ssh`, `serve_ssh_tui`) now advertises its public host keys to control (`HostInfo.sshHostKeys`) and withdraws them when it stops, so a peer's `tailscale ssh` can check them.
  `/debug/prefs` reports `RunSSH` as true while such a server runs.
  Servers on other ports work as before and are not advertised.
  Added `SshServers` and `Runtime::ssh_servers`.
  **Breaking:** `ts_control::Config` has the new public field `ssh_servers`. A literal that lists every field must add `ssh_servers: Default::default()`, and a pattern that lists every field must add it or `..`.
* **ssh:** The SSH server closes a connection that has not authenticated within 120 seconds, so a silent peer cannot keep one of the 64 connection slots.
  Each approval step of a check rule moves the deadline to 35 minutes from its start.
  A custom `TailnetServer` opts in by keeping the sender that the new `set_login_deadline` method gives it.
* **ssh:** A session recording now names the login of the owner of the node the session came from
  (`srcNodeUser`). A tagged node still records its tags instead.
  **Breaking:** `ssh::ChannelContext` has the new public field `src_login`, the login name of the
  peer's owner. Code that builds one must set it, and a pattern that lists every field must add it
  or `..`.
* **ssh, security:** A session now ends when the tailnet's SSH policy no longer allows it. The server
  asked the policy at login and for each new session only, so an open session outlived the user's
  access. It now asks again on every policy change and when the rule that let the client
  in expires. If the client is denied, or would get another local user, a check or fewer rights,
  each of its sessions gets `Access revoked.` and ends, and the connection closes. An approval that
  expires into a check keeps its open sessions. A logout ends every session. A closed session no
  longer leaves its shell unreaped or its recording open when a background process holds the
  terminal or the recorder stops reading. `TailnetServer` has a new method, `set_close`, with
  a default that does nothing.
* **ssh, security:** Rules for a user now work. The server ignored every rule in the tailnet's SSH
  policy that names a user by login (a `userLogin` principal). That includes reject rules, so a
  later, broader accept rule could let in a user whom the policy rejects. If your policy has reject
  rules for users, update. A `userLogin` principal now matches the nodes of the user with that
  login. `Device::authorize_ssh` also denies a node when control sent no profile for its owner,
  whatever the rule says.
* **status:** `StatusNode::active` now tells whether this node sent the peer a WireGuard packet
  in the last 45 seconds. Before, packets that only claimed to come from the peer kept
  it active, because received data counted before WireGuard had accepted it.
* **status:** The LocalAPI `/localapi/v0/status` body is now the `ipnstate.Status` JSON that existing LocalAPI clients read. **The format changed:** `self` is `Self`, the `peers` list is a `Peer` map
  keyed by node key, field names are those of `ipnstate`, and times are RFC 3339 instead of Unix seconds. What the
  node does not know (endpoint candidates) is empty, and
  `CapMap` has names without values.
* **status:** `Status` now has the node's `state` (with `DeviceState::auth_url()`), `backend_state`, `tun`, `cert_domains` and `users`, and `TailnetStatus` has `name` and
  `magic_dns_enabled`. `StatusNode` has the numeric id, node key, host name, OS, owner, sharer,
  tags, creation and key-expiry times, capability names, PeerAPI URLs and the sharee and
  exit-node flags.
  Code that builds these structs by hand must set the new fields; `Status` and `TailnetStatus`
  now have a `Default` for that. `Location::from_hostinfo` is gone: read `Node::extra.host`.
* **status:** `Device::status` no longer blocks while the first registration waits for a person
  or an admin. It answers with the state, and so the URL to visit, and no nodes.
* **control:** A node whose `Location` has an escaped character, such as `&`, is no longer refused.
* **status:** `StatusNode` gains `primary_routes`, `location` and `active`. Code that builds a `StatusNode` with a
  struct literal must set the three new fields (`Vec::new()`, `None`, `false` keep the old
  meaning). `tailscale::Location` is the new owned location type.
* **status:** `Status.extra_records` (verbatim `Vec<DnsRecord>`, preserving original names, types, and non-address records such as `TXT`) and `StatusNode.taildrop_target` (with new enum `TaildropTargetStatus`, supporting both `peerapi4` and `peerapi6`) are now populated from the netmap and serialized in LocalAPI `/status` as `ExtraRecords` and `TaildropTarget`. **Breaking:** a `Status` or `StatusNode` struct literal must add `extra_records` or `taildrop_target`, and `NodeExtra` / `DnsConfig` add `peerapi6_port` and `raw_extra_records`.
* **runtime:** A node asks the STUN servers for its public address again when the DERP map changes.
  Before, new STUN servers were first used by the next periodic request, up to 26 seconds later.
* **runtime:** A node asks the STUN servers for its public address as soon as it has a peer. Before,
  the first request came after 20 seconds, and traffic stayed on DERP until then.
* **runtime:** While the network is down, a node keeps the public address it knows and stops the STUN
  requests that look for it. A network check that the program starts still sends its own. When the
  network is back, the node asks the STUN servers at once, also when the program only calls
  `Device::set_network_up`.
* **magicsock:** A STUN request sent while the socket is being replaced no longer ignores its
  reply. Before, the node could miss its public address until the next STUN round.
* **taildrop:** Added Taildrop resume on both the receiver (`GET /v0/put/` partial listing, `GET /v0/put/<name>` 64 KiB SHA-256 block checksum stream, per-peer client-ID partial isolation, strict `Range` header and percent-decode validation, and `.deleted` tombstone reaping) and the sender (`GET /v0/put/<name>` checksum probe with chunked and EOF-delimited decoding, block-skipping resume reader, and `Range: bytes=<offset>-` PUT). Breaking: `ts_runtime::taildrop::TaildropError` gains the `Busy` variant.
* **netstack:** Set `Config::tcp_receive_buffer_size` to reserve a larger TCP receive
  window without increasing send buffers. Each socket allocates the requested size
  up front, capped at 8 MiB. Existing defaults stay at 256 KiB per direction.
  Exhaustive config literals need `tcp_receive_buffer_size: None` to keep the shared size.
* **tka:** Add Tailnet Lock write operations on `Device`: `tka_modify`,
  `tka_add_keys`, `tka_remove_keys`, `tka_affected_sigs`, `tka_sign_with_rotation`,
  `tka_wrap_preauth_key`, `tka_sign_auth_key`, `tka_generate_recovery_aum`,
  `tka_cosign_recovery_aum`, `tka_submit_recovery_aum`, and `tka_init_with_keys`.
  `Device::tka_init` now also signs multi-node `NeedSignatures` responses.
* **dataplane:** A decrypted packet reaches the TUN device or the netstack at the length its IP
  header states. Before, up to 15 bytes of the sender's padding came with it.
* **tsnet:** A persistent `tsnet::Server` with neither `dir` nor `store` now keeps its identity
  under the user's configuration directory, in `tsnet-<program>` (for example
  `~/.config/tsnet-myapp` on Linux), instead of registering a new node on every run. Ephemeral
  servers keep a fresh in-memory identity. To keep the old behaviour, set `ephemeral = true` or
  pass `store = Some(Arc::new(MemStore::default()))`.
* **tsnet:** `TSNET_FORCE_LOGIN=1` now makes a `tsnet::Server` that starts on a stored identity
  log in again with a new node key, with its auth key if it has one. `Server::up` waits for that
  login. A value that is not a boolean fails the start with the new `Error::InvalidEnv`.
* **tsnet:** `FunnelOptions::tls` is now used instead of ignored: your acceptor terminates the
  Funnel connections, and the tailnet ones too without `funnel_only`. The node's own certificate
  is not requested. With a TUN device the listener serves the Funnel connections only. Outside the
  facade, call the new `Device::listen_funnel_with_tls`.
* **tsnet:** `Server::up` goes on waiting when control cannot be reached or answers with an error that
  says nothing about the login. The node tries again by itself, so a short outage at
  start no longer fails the call. It still ends when control refuses the login or a person has to
  visit a URL. The `exit_node` example waits in the same way until its time limit.
* **tun:** On Linux, one packet that the TUN device refuses no longer loses the packets behind it
  in the same batch.
* **runtime:** A TUN node with no interface name now takes the platform's default, as `tailscaled`
  does: `tailscale0` on Linux, `Tailscale` on Windows and the next free `utunN` on macOS. Before,
  the default was `tailscale0` everywhere, which macOS refuses, so a macOS TUN node without a name
  did not start. A bare `utun` in `TunConfig::name` also asks macOS for the next free number.
- **tun**: drop this node's own disco packets if they appear on the TUN device (outbound or inbound), so an unbound socket family cannot confirm a direct path through the tunnel.
* **host_net:** The name of a TUN interface may contain `-`, `_` and `.`, such as `my-tun0`. Before,
  such a device stopped with a route error.
* **host-net, runtime:** On Linux and macOS, a TUN node now puts its tailnet IPv6 address on the
  interface, as `tailscaled` does, so the host can use IPv6 inside the tailnet. This does not depend
  on `enable_ipv6`, which now only covers IPv6 outside the tunnel and the userspace netstack. Programs
  that listen on `[::]` become reachable from peers over IPv6, under the same access rules as IPv4.
  To keep the address off on Linux, turn off IPv6 on the interface with `sysctl`.
  * **Breaking:** `ts_host_net::HostNetError` has a new variant, `Address`. The new method
    `routes_in_place` tells whether the routes went in all the same.
* **runtime:** A TUN node with an IPv6 address now also routes the IPv6 address of MagicDNS,
  `fd7a:115c:a1e0::53`, into the tunnel, so the host reaches it before any peer is known.
* **runtime, device:** In TUN mode, `Device::tailscale_ips` returns the IPv6 address of the node and
  `Device::ping` accepts IPv6 peers without `enable_ipv6`.
* **runtime:** In TUN mode, MagicDNS now gets answers from DNS servers that it reaches over the
  tailnet. Before, the client saw `SERVFAIL`, over UDP and over TCP. This affected split-DNS servers
  on a tailnet address, DNS servers behind a subnet router or an exit node, and the DNS proxy of an
  exit node. The queries went out from a userspace network stack that has no address in TUN mode.
  They now use sockets of the host that are bound to the TUN interface. If that bind fails, the query
  fails too. It never goes out over another network. On Windows such queries still fail, with an
  error in the log.
* **runtime:** In TUN mode, MagicDNS uses DNS servers with an IPv6 address in the tailnet or behind
  a subnet router without `enable_ipv6`. A public IPv6 DNS server behind an exit node still needs
  it.
* **runtime:** On macOS, a TUN node now hands traffic from the host to the node's own tailnet
  addresses back to the host, as `tailscaled` does. Before, the ping or connection was lost.
* **TUN:** Deliver packets to MagicDNS and the overlay in bounded batches even
  when the device stays readable. A read error now ends the batch.
* **magicsock:** The `probe-udp-lifetime` node attribute is now honoured. When control sets it, this
  node measures how long an idle direct path survives NATs and firewalls and reports it in the
  `magicsock_udp_lifetime_*` metrics. It is off by default. New:
  `MagicSock::set_probe_udp_lifetime`, `MagicSock::send_lifetime_pings` and
  `Node::probe_udp_lifetime`.
* **magicsock:** A ping to a peer relay that could not be sent no longer counts as unanswered. A
  short local network failure could stop the copies that a node sends through an untrusted relay
  path until the relay answered again.
* **runtime:** A peer whose direct path stops being trusted no longer loses packets while the
  path is checked again. Each packet goes over DERP and to the peer's last direct address, until the path is trusted again or the address is cleared.
* **runtime:** While a peer-relay path that is no longer trusted is checked again, each packet goes
  to the last relay address and, when the peer has a DERP route, over DERP too, until a
  path is trusted again or the address is cleared.
* **http:** The upgrade requests to a control server and to a DERP server name only the path in the
  request line, and put the port in the `Host` header when it is not the default one. Some servers
  and proxies refused the old form.
* **control:** Keep the user's profile picture that control sends: `UserProfile::profile_pic_url`,
  the `Tailscale-User-Profile-Pic` header of Serve, and the status JSON. A picture URL with a `&`,
  or one that is not a valid URL, no longer makes the whole netmap fail to decode. **Breaking:**
  `UserProfile` has the new field `profile_pic_url`, and the wire types `Login`, `User` and
  `UserProfile` hold the picture as text.
* **control / runtime:** Add Noise request helpers for web client browser-session auth (`/machine/webclient/init` and `/machine/webclient/wait`).
  Added `WebClientAuthResponse`, `WebClientError`, `ts_control::{web_client_init, web_client_wait}`, `Runtime::{web_client_init, web_client_wait}`, and `Device::{web_client_init, web_client_wait}` with bounded wait timeouts and full log/Debug redaction of the auth URL and session ID.
* **serve:** `Device::whois` now names the tailnet peer behind a connection that a `TCPForward`
  port of `set_serve_config` forwards. Pass the source `ip:port` the local backend sees, while the
  connection is open. `Device::whois_proto` asks for TCP or UDP alone. An address that matches
  nothing can now take 360 ms to answer, or 180 ms with a protocol; pass port 0 to skip that lookup.
* **device:** `Device::whois_node_key` finds the node, a peer or this node, that holds a node key. The answer has the same shape as `Device::whois`.
* **control:** The `Debug` output of `WifConfig` no longer shows the auth key, the client ID, the
  client secret and the ID token. A program that logged the struct wrote them to its log.
* **control:** With the `identity-federation` feature, a non-empty `WifConfig::client_secret` that
  does not start with `tskey-client-` is now used as the auth key. Before, it was ignored.
  It applies only when `auth_key` is empty, and it skips the WIF exchange.
* **host_net:** TUN mode now sets up host networking on Windows, where it stopped at start before. It
  programs the interface addresses, the routes and DNS (Name Resolution Policy Table rules and the
  search domains), and `clean_up_dns` removes the rules an earlier process left. For now
  a TUN node on Windows refuses an exit node and accepted subnet routes, at start and in
  `set_exit_node` and `set_accept_routes`. Run one node per Windows machine. The backend has not run
  on a Windows host yet.
- **host-net (Windows)**: keep the IPv6 MagicDNS nameserver (`fd7a:115c:a1e0::53`) in NRPT rules and the IPv6 adapter `NameServer` registry value when the TUN adapter has a tailnet IPv6 address. Not yet run on a Windows host.
- **netns / netmon (Windows)**: bind Windows underlay sockets (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`, including both families on dual-stack IPv6 UDP sockets) to the non-Tailscale default interface, watch Windows interface/route/address changes in `SystemLinkMonitor`, and start the Windows link monitor automatically in TUN mode so sockets rebind when the host comes online or changes adapters (the UDP socket of the peer relay server stays unbound). Not yet run on a Windows host.
- **dns**: route host-dialed encrypted DNS (`DialTransport::Host`) through `ts_netns::connect_tcp` on Linux, macOS, and Windows.
<!-- /changelog.d -->

## [0.68.0](https://github.com/GeiserX/tailscale-rs/compare/v0.67.0...v0.68.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* **control,runtime:** reject unsupported app-connector advertising before connecting ([#946](https://github.com/GeiserX/tailscale-rs/issues/946))
* **host_net,runtime:** stop IPv6 and LAN traffic leaking around a TUN exit node ([#908](https://github.com/GeiserX/tailscale-rs/issues/908))

### Features

* **control:** pause the control client while the host link is offline ([#882](https://github.com/GeiserX/tailscale-rs/issues/882)) ([a8846bc](https://github.com/GeiserX/tailscale-rs/commit/a8846bcc6dcad2c3898f6c120d6adbd37ac2cc04))
* **control:** serve Prometheus client metrics on c2n /debug/metrics ([#897](https://github.com/GeiserX/tailscale-rs/issues/897)) ([a2169af](https://github.com/GeiserX/tailscale-rs/commit/a2169afae2f1dd0a7a8f0f2b3ce3f807c013367f))
* **exit_node:** recover direct paths and refresh the host resolver after network changes ([#941](https://github.com/GeiserX/tailscale-rs/issues/941)) ([116d13c](https://github.com/GeiserX/tailscale-rs/commit/116d13c47ca637eb8d249f76aa0b8c15b368e7b7))
* **forwarder:** relay subnet-route ICMP echo requests as bounded system pings ([#923](https://github.com/GeiserX/tailscale-rs/issues/923)) ([f6523ea](https://github.com/GeiserX/tailscale-rs/commit/f6523ea896ce7fe2c628cd58f7bc32a36194c6cb))
* **keys:** accept tlpub: prefix when parsing Tailnet Lock public keys ([#932](https://github.com/GeiserX/tailscale-rs/issues/932)) ([7024cd0](https://github.com/GeiserX/tailscale-rs/commit/7024cd0d4934c0557383e4e99073528f8eb4b888))
* **runtime:** expose non-blocking health tracker with Go grace delays ([#899](https://github.com/GeiserX/tailscale-rs/issues/899)) ([a8066a0](https://github.com/GeiserX/tailscale-rs/commit/a8066a03e3bc5793f12b53a8bcfe22599cc62f17))
* **runtime:** select hybrid WireGuard handshakes per peer at capability 152 ([#931](https://github.com/GeiserX/tailscale-rs/issues/931)) ([0d84543](https://github.com/GeiserX/tailscale-rs/commit/0d8454383ceb4602af86fec59c8266f993065516))
* **runtime:** serve MagicDNS over UDP and TCP on the TUN IPv6 service address ([#937](https://github.com/GeiserX/tailscale-rs/issues/937)) ([8956090](https://github.com/GeiserX/tailscale-rs/commit/8956090616f0397f803f77bc6f07ee17cf4bf8a1))
* **runtime:** support IPN bus peer deltas, patches, and suspend/resume ([#914](https://github.com/GeiserX/tailscale-rs/issues/914)) ([e8c3a4f](https://github.com/GeiserX/tailscale-rs/commit/e8c3a4f42b4f20ba93d0b1200b47e965a3c22c7f))
* **tka,control:** join locked tailnets using pre-signed auth keys ([#933](https://github.com/GeiserX/tailscale-rs/issues/933)) ([82e84cd](https://github.com/GeiserX/tailscale-rs/commit/82e84cdd2c98c32624e3b196352f1641118cb374))
* **tls:** renew TLS listener certificates in the background without restarting listeners ([#900](https://github.com/GeiserX/tailscale-rs/issues/900)) ([fdaac8a](https://github.com/GeiserX/tailscale-rs/commit/fdaac8a75fa22933fb10327b8d799ba479eedea4))
* **tsnet:** default empty Server hostname to executable program name like Go ([#926](https://github.com/GeiserX/tailscale-rs/issues/926)) ([43559e2](https://github.com/GeiserX/tailscale-rs/commit/43559e2ae29f26a5d2491f39e184f987f741eb9f))
* **tsnet:** expose register_fallback_tcp_handler and capture_pcap on Server ([#928](https://github.com/GeiserX/tailscale-rs/issues/928)) ([aedfcca](https://github.com/GeiserX/tailscale-rs/commit/aedfcca8f9b5deadf9770762f102483d3e7531ae))
* **tsnet:** read TS_AUTHKEY, TS_CONTROL_URL, and OAuth env fallbacks like Go ([#924](https://github.com/GeiserX/tailscale-rs/issues/924)) ([0cd3bca](https://github.com/GeiserX/tailscale-rs/commit/0cd3bca8103296b975aa1a16d56add59715fb291))


### Bug Fixes

* address PR [#960](https://github.com/GeiserX/tailscale-rs/issues/960) review findings across bindings, health, TKA, and cert cache ([2170325](https://github.com/GeiserX/tailscale-rs/commit/217032568daf55da1f1d71bcd730cdcfaf7b4a65))
* **beads:** stop hung bd at the hook timeout with v1.4.0 shims ([e0c7566](https://github.com/GeiserX/tailscale-rs/commit/e0c7566e46372b135069b72600d5c5702d5d998c))
* **bindings:** harden shared key-file persistence with path lease and retry ([388f436](https://github.com/GeiserX/tailscale-rs/commit/388f436f0352a827a72b5ff0c1d7a4fb922b27d0))
* **cert:** keep ACME orders that ask for a long Retry-After ([43e8704](https://github.com/GeiserX/tailscale-rs/commit/43e87040f560f4f8b0aea93c306356a59a717d38))
* **config:** keep the bindings' key-file helpers out of the stable API ([91e632f](https://github.com/GeiserX/tailscale-rs/commit/91e632f6a3d4d3cd98eb59e0a5f10686a7c8a0a6))
* **control,runtime:** address engine-fifteen review findings ([1ee07ad](https://github.com/GeiserX/tailscale-rs/commit/1ee07ad2c1ac09177e46e5325980a6b29383c3b8))
* **control,runtime:** reject unsupported app-connector advertising before connecting ([#946](https://github.com/GeiserX/tailscale-rs/issues/946)) ([b12b6c4](https://github.com/GeiserX/tailscale-rs/commit/b12b6c4dd17a4eb37b9f731e3e1949c562f581b1))
* **control:** cache the control server key so ACE reconnects do not need direct /key ([#913](https://github.com/GeiserX/tailscale-rs/issues/913)) ([0ed7a92](https://github.com/GeiserX/tailscale-rs/commit/0ed7a923ed26de72c17079aeba6d63f11f4020e5))
* **control:** hold a pending login while the host link is offline ([d865024](https://github.com/GeiserX/tailscale-rs/commit/d86502486d84a1be0c8722aa3b4865a79db4594d))
* **control:** keep peer capability version when control restates a patchable peer row ([#915](https://github.com/GeiserX/tailscale-rs/issues/915)) ([116fc7e](https://github.com/GeiserX/tailscale-rs/commit/116fc7ebddfc1d069a2304bd283d9fc7b2bb8204))
* **control:** keep the committed key polling during a pending login ([#935](https://github.com/GeiserX/tailscale-rs/issues/935)) ([3712b12](https://github.com/GeiserX/tailscale-rs/commit/3712b12a50729f398719c8486f1b9e5b26265bae))
* **control:** match Go vipServiceHash bytes for HostInfo.ServicesHash ([#927](https://github.com/GeiserX/tailscale-rs/issues/927)) ([350b495](https://github.com/GeiserX/tailscale-rs/commit/350b495cb951c9881c80c9c3ca6f29f900c56a2e))
* **control:** pause map stream on control's Debug.SleepSeconds backpressure ([#925](https://github.com/GeiserX/tailscale-rs/issues/925)) ([9866cea](https://github.com/GeiserX/tailscale-rs/commit/9866cea6b5b93876a113726d7c6bde9260f964b6))
* **dataplane:** bound runtime overlay input so a stalled dataplane cannot grow memory without limit ([#880](https://github.com/GeiserX/tailscale-rs/issues/880)) ([0858751](https://github.com/GeiserX/tailscale-rs/commit/0858751acded5513165cf4d4fd2caf4fc072da8b))
* **derp:** close dead DERP connections on rebind and ping survivors ([#871](https://github.com/GeiserX/tailscale-rs/issues/871)) ([772b6ac](https://github.com/GeiserX/tailscale-rs/commit/772b6acaf747ae7084d4eee9aa4548109c070b51))
* **dns:** echo query flags, answer malformed queries with FORMERR, and preserve compressed questions on truncation ([#920](https://github.com/GeiserX/tailscale-rs/issues/920)) ([c03485a](https://github.com/GeiserX/tailscale-rs/commit/c03485a2f2aedbf0e35ec9df65f449f663a0be53))
* **dns:** keep DNS-over-TCP connections open after unanswered queries and match Go's 45s idle timeout ([#921](https://github.com/GeiserX/tailscale-rs/issues/921)) ([3b6d941](https://github.com/GeiserX/tailscale-rs/commit/3b6d9411c74244c7ec6451582a23c7f5a7fc7f85))
* **dns:** keep split DNS when the overlay has no route to the global resolver ([0207fdd](https://github.com/GeiserX/tailscale-rs/commit/0207fdd693a0eef7801ed4ce1e94f40d902e4f65))
* **dns:** send all host DNS through MagicDNS when an exit node or global resolver handles it ([#872](https://github.com/GeiserX/tailscale-rs/issues/872)) ([f0b039f](https://github.com/GeiserX/tailscale-rs/commit/f0b039f135afbcae4cdb9297182b5072b64fe9a6))
* **dns:** stop Bonjour browse queries leaking to upstream resolvers ([#919](https://github.com/GeiserX/tailscale-rs/issues/919)) ([fbfe02c](https://github.com/GeiserX/tailscale-rs/commit/fbfe02cbf0d669fe3886fc0783fb86a17ca1242e))
* **elixir:** persist rotated node keys back to the loaded key file ([#894](https://github.com/GeiserX/tailscale-rs/issues/894)) ([3e1c1bf](https://github.com/GeiserX/tailscale-rs/commit/3e1c1bf6f30ec752c2b2792df0b8239072874ff0))
* **examples:** honour stop signals while exit_node Device::new is pending ([002d044](https://github.com/GeiserX/tailscale-rs/commit/002d044320341680b06c868f2a524538afe5a1c1))
* **exit_node:** persist accepted node keys across restarts ([#940](https://github.com/GeiserX/tailscale-rs/issues/940)) ([09fdf3c](https://github.com/GeiserX/tailscale-rs/commit/09fdf3cc94ad9e73f9d75564e67e0fbb425c85e5))
* **ffi:** keep TKA side table free of private key bytes ([ffca032](https://github.com/GeiserX/tailscale-rs/commit/ffca03269bb7beb3d2613be056fd11637467933f))
* **ffi:** merge disallowed TKA state IDs monotonically and gate binary dispatch ([b936a30](https://github.com/GeiserX/tailscale-rs/commit/b936a3040c13ecd240583a159159f9ef08530d54))
* **ffi:** persist rotated node keys back to the loaded key file ([#893](https://github.com/GeiserX/tailscale-rs/issues/893)) ([79af395](https://github.com/GeiserX/tailscale-rs/commit/79af395b85e8db50d58206b01c3bfa0a1ae598ff))
* **forwarder:** abort in-flight TCP splice tasks when the forwarder stops ([#916](https://github.com/GeiserX/tailscale-rs/issues/916)) ([c039e01](https://github.com/GeiserX/tailscale-rs/commit/c039e01b4beec0756f92297f0a542c0c8713e17b))
* **forwarder:** stop an expired gated handshake from reaching the next flow on its four-tuple ([#950](https://github.com/GeiserX/tailscale-rs/issues/950)) ([8a2ca18](https://github.com/GeiserX/tailscale-rs/commit/8a2ca18146681fe2212a43677050f374cea0c8d2))
* **host_net,runtime:** confirm a missing throw route, drop old LAN subnets on link change ([375d343](https://github.com/GeiserX/tailscale-rs/commit/375d34343f86f13c9a3433f4c114ee36d4b310d1))
* **host_net,runtime:** propagate republish errors, clear LAN cache on exit clear, harden route stderr checks ([b5a4a4f](https://github.com/GeiserX/tailscale-rs/commit/b5a4a4fbfef46c906756a750f368eaf09a16240a))
* **host_net,runtime:** report failed route deletes and keep DNS off until routes return ([a01f881](https://github.com/GeiserX/tailscale-rs/commit/a01f88154de1f44885bf3a68e2932f6c458abad6))
* **host_net,runtime:** stop IPv6 and LAN traffic leaking around a TUN exit node ([#908](https://github.com/GeiserX/tailscale-rs/issues/908)) ([a41f7f2](https://github.com/GeiserX/tailscale-rs/commit/a41f7f21ce548b69ac5afc778e6e3b73b319394a))
* **host_net:** bring a displaced Linux throw route back after a failed rollback ([abb5c0d](https://github.com/GeiserX/tailscale-rs/commit/abb5c0d3ad580cbaa2228fdedee4e8eee6757e74))
* **host_net:** defer Linux throw routes until tracked TUN routes leave table 52 ([16a69d0](https://github.com/GeiserX/tailscale-rs/commit/16a69d062698c68f28116a9411aa889133054612))
* **host_net:** do not preserve leftover throws from failed rollback ([0b66af0](https://github.com/GeiserX/tailscale-rs/commit/0b66af04449ee7b0917831034ef319ac0f0e4d01))
* **host_net:** forget a new throw replaced by a TUN route in the same apply ([ff403fb](https://github.com/GeiserX/tailscale-rs/commit/ff403fbc0b200006e0ef412ca98ff36d7e3feb79))
* **host_net:** keep displaced throw restores retryable across applies ([ae2e3fa](https://github.com/GeiserX/tailscale-rs/commit/ae2e3fa3812857ec3de470225724efeb9de0bf9b))
* **host_net:** keep Go's throw-then-delete order and restore the TUN route on rollback ([a463607](https://github.com/GeiserX/tailscale-rs/commit/a463607233d8495616bc41971cde9efe7fd60e7c))
* **host_net:** keep Linux exit routing correct across IPv6, failures and foreign tables ([fdc2465](https://github.com/GeiserX/tailscale-rs/commit/fdc24651dce113f71f485f86f5065adcc3d34c5b))
* **host_net:** keep restored pending throws on unrelated add failure ([cc8187f](https://github.com/GeiserX/tailscale-rs/commit/cc8187f73fd58cc69c292d110f23469d742bf81f))
* **host_net:** keep table-52 route and throw tracking disjoint across cleanup, initial rollback, and interface checks ([d59b48e](https://github.com/GeiserX/tailscale-rs/commit/d59b48e6b39100277240856f7b3eeb6835458ea1))
* **host_net:** keep tracking a TUN route that went in over a new throw so teardown deletes it ([01b422b](https://github.com/GeiserX/tailscale-rs/commit/01b422b36bb56dac1879dc5dd9557850dc33b2b4))
* **host_net:** record displaced throw restore even when TUN route survives rollback ([334dea2](https://github.com/GeiserX/tailscale-rs/commit/334dea22626e64c48ddb382cde4056ec7b20c0bc))
* **host_net:** restore overwritten Linux throw routes on rollback ([#944](https://github.com/GeiserX/tailscale-rs/issues/944)) ([4563530](https://github.com/GeiserX/tailscale-rs/commit/4563530da3a07d3e42c0e087a51f9bff8aa79b68))
* **host_net:** retry failed rollback throw restores and propagate stale throw cleanup errors ([4f19506](https://github.com/GeiserX/tailscale-rs/commit/4f19506646b6dc4be10057f6b9556b7f88290c8c))
* **host_net:** route a prefix in both TUN and local routes only into the TUN, as Go ends up ([8155887](https://github.com/GeiserX/tailscale-rs/commit/81558879bde89d82b2f7d72ad23d49c1f8cfe888))
* **host_net:** stop Linux exit-node routes capturing the node's own WireGuard traffic ([#884](https://github.com/GeiserX/tailscale-rs/issues/884)) ([9c04087](https://github.com/GeiserX/tailscale-rs/commit/9c040870be5dbc6a607e6a5c8afbb8cd93d3e06a))
* **host_net:** treat a route macOS refuses as a failure ([b5b608c](https://github.com/GeiserX/tailscale-rs/commit/b5b608c8cf675cff06bac3c5b92e2ed2c37eeb54))
* **host-net:** preserve fallback throws across failed applies until TUN restore ([8927810](https://github.com/GeiserX/tailscale-rs/commit/8927810d09a9b310c9527f429409af81b9a3b396))
* **host-net:** preserve fallback-throw invariant across rollback and committed apply ([5aa7dc5](https://github.com/GeiserX/tailscale-rs/commit/5aa7dc50bef618418583c5e178eba30ebe4c0b77))
* **magicsock:** rebind on fatal socket errors and ReSTUN on DERP receive errors ([#875](https://github.com/GeiserX/tailscale-rs/issues/875)) ([c989a03](https://github.com/GeiserX/tailscale-rs/commit/c989a03f8ae04f4619aa602ed46e38b8cd07aad5))
* **netns:** keep TUN exit-node routes from capturing control, netcheck and portmapper sockets ([#904](https://github.com/GeiserX/tailscale-rs/issues/904)) ([caf4391](https://github.com/GeiserX/tailscale-rs/commit/caf4391511ea07b54ef75a461fff90f2394e10cc))
* **netns:** keep TUN exit-node routes from capturing the node's own WireGuard and DERP traffic ([#879](https://github.com/GeiserX/tailscale-rs/issues/879)) ([eeb088e](https://github.com/GeiserX/tailscale-rs/commit/eeb088e36d4a18d493a6b91cefa32872a37bac07))
* **packetfilter-serde:** skip an escaped SrcIPs capability instead of rejecting the map ([e59d22e](https://github.com/GeiserX/tailscale-rs/commit/e59d22ee01a3650e39a2242d9935085e527cc8b4))
* **packetfilter-serde:** skip null DstPorts elements and decode escaped IP strings ([bb9c2fa](https://github.com/GeiserX/tailscale-rs/commit/bb9c2fa817bd1e26365e8268c887facf1af2ef0a))
* **packetfilter:** drop out-of-range IP protocols when compiling rules ([#883](https://github.com/GeiserX/tailscale-rs/issues/883)) ([c3dc9af](https://github.com/GeiserX/tailscale-rs/commit/c3dc9af1d1ce659a36f797187368dda12ccaeebc))
* **packetfilter:** resolve node capabilities so cap-sourced ACL rules match in production ([#885](https://github.com/GeiserX/tailscale-rs/issues/885)) ([07b0ee5](https://github.com/GeiserX/tailscale-rs/commit/07b0ee5ec06dd775a5d59ae6f9849b9938493f4d))
* **packetfilter:** skip filter entries Go refuses, so one bad CIDR never widens a rule or breaks the netmap ([#887](https://github.com/GeiserX/tailscale-rs/issues/887)) ([b9c4df9](https://github.com/GeiserX/tailscale-rs/commit/b9c4df9e220fc4683815dc88a90d6cb6d855b937))
* **packetfilter:** withhold node caps on ambiguous source addresses ([a37155c](https://github.com/GeiserX/tailscale-rs/commit/a37155c68bd43eef65f156ec1db19887e650a3ea))
* **peerapi:** enforce per-handler peer capabilities so unauthorized tailnet peers cannot upload files or inject Funnel ingress ([#918](https://github.com/GeiserX/tailscale-rs/issues/918)) ([fc442bd](https://github.com/GeiserX/tailscale-rs/commit/fc442bdfe465e0d6f8eae57cd4c3b7214f32a63f))
* **python:** persist rotated node keys back to the loaded key file ([#895](https://github.com/GeiserX/tailscale-rs/issues/895)) ([2743da3](https://github.com/GeiserX/tailscale-rs/commit/2743da301b8a25df9fb23a10e30077e7f1e0ce9a))
* **release:** publish geiserx_ts_netns before the crates that use it ([954a95b](https://github.com/GeiserX/tailscale-rs/commit/954a95bdc3043e420fa5e1539d273ebafa80b6af))
* resolve open CodeRabbit findings across control, tunnel, and runtime ([28fd8e2](https://github.com/GeiserX/tailscale-rs/commit/28fd8e2d7e019ab862e7dce95c0984b46c69fff7))
* **runtime:** clear cached LAN subnets on every major link change ([5ae9517](https://github.com/GeiserX/tailscale-rs/commit/5ae951775e52320585b89097a315539ca9060790))
* **runtime:** clear DERP connected flag before redialing after rebind close ([1296c9d](https://github.com/GeiserX/tailscale-rs/commit/1296c9dbc4a711ec6bcd550f76df6695c601ed1c))
* **runtime:** clear exit_doh in TunActor dns_view while withdrawn ([c1eddae](https://github.com/GeiserX/tailscale-rs/commit/c1eddae3b7abf6291c5b404b4f5b548fb437dff5))
* **runtime:** install TUN default route whenever an exit node is configured so unmatched traffic drops instead of leaking ([#903](https://github.com/GeiserX/tailscale-rs/issues/903)) ([ec6ee1f](https://github.com/GeiserX/tailscale-rs/commit/ec6ee1f2758a4edd915ebc5626eb2959514d7c71))
* **runtime:** keep DNS withdrawal retry armed after live routes recover ([359cd53](https://github.com/GeiserX/tailscale-rs/commit/359cd53e90187a3183ac7fc705848703a7ebba6f))
* **runtime:** keep exit-node traffic in the tunnel when a live route update fails ([#939](https://github.com/GeiserX/tailscale-rs/issues/939)) ([3ddde89](https://github.com/GeiserX/tailscale-rs/commit/3ddde8919f2e191611937d570dc7493c51c0ec40))
* **runtime:** keep LAN routes current and the TUN bypass off after a failed start ([b1d37cf](https://github.com/GeiserX/tailscale-rs/commit/b1d37cfe45c7e81f739e2fd3df8ce6819fc18713))
* **runtime:** keep obsolete-route cleanup pending across live recovery ([11f045e](https://github.com/GeiserX/tailscale-rs/commit/11f045ec824ba8bb4e334e9844a0d942427026d1))
* **runtime:** keep the withdrawal retry armable after an expiry wake clears DNS ([8b8d51c](https://github.com/GeiserX/tailscale-rs/commit/8b8d51cc96784e00a7b012787d46aad73aaf97d0))
* **runtime:** let a resumed IPN watcher rebase on the current peers and self node ([67b1f6e](https://github.com/GeiserX/tailscale-rs/commit/67b1f6e2efcc787ab6f40f0317e1d5840580c46d))
* **runtime:** reconcile pending DNS withdrawal on failed live-recovery wakes ([44f2011](https://github.com/GeiserX/tailscale-rs/commit/44f20117d512b691cacb7c0e8151cf035908cdf9))
* **runtime:** refuse peerapi_port in TUN mode so no unbound port is advertised ([#881](https://github.com/GeiserX/tailscale-rs/issues/881)) ([c3506ca](https://github.com/GeiserX/tailscale-rs/commit/c3506cadfc2d7c8f07c41377599fae11d94af7ce))
* **runtime:** remove TUN host routes and DNS while the key is expired or the node is removed, as Go does ([#945](https://github.com/GeiserX/tailscale-rs/issues/945)) ([09ae1cc](https://github.com/GeiserX/tailscale-rs/commit/09ae1cc0f59091e202490f4a8687fbeb825cc894))
* **runtime:** report a failed TUN route update in status health, as Go does ([60ba64f](https://github.com/GeiserX/tailscale-rs/commit/60ba64ffe10f421cae80405e310d64e7df966051))
* **runtime:** retry failed host DNS withdrawal with bounded backoff ([586ce6d](https://github.com/GeiserX/tailscale-rs/commit/586ce6df6bf07abfe664823b564214311619aa77))
* **runtime:** retry failed live recovery from withdrawal with bounded backoff ([235f714](https://github.com/GeiserX/tailscale-rs/commit/235f7149953f1157e60d269e4a89c3511ca57091))
* **runtime:** retry pending withdrawal route cleanup on major link change ([f809d5d](https://github.com/GeiserX/tailscale-rs/commit/f809d5ddf003b55b1e8d3d0f369f6ccb3de5ea97))
* **runtime:** retry pending withdrawal route cleanup with bounded backoff ([4a2024c](https://github.com/GeiserX/tailscale-rs/commit/4a2024c257c87a359e1796fcde32edfefa92f064))
* **runtime:** retry withdrawn route recovery on every link change ([3a28572](https://github.com/GeiserX/tailscale-rs/commit/3a2857256e771677f67ce0bc4d2a92b1aaa1e04e))
* **runtime:** RST rejected or declined fallback TCP SYNs before handshake ([#922](https://github.com/GeiserX/tailscale-rs/issues/922)) ([e6c90d6](https://github.com/GeiserX/tailscale-rs/commit/e6c90d60f11eb1fb45c6f4dac301957591327f59))
* **runtime:** stop dropping a peer's packets for up to 2 s after its trusted path lapses ([#952](https://github.com/GeiserX/tailscale-rs/issues/952)) ([e1a8041](https://github.com/GeiserX/tailscale-rs/commit/e1a8041aa3cdfa4ab757c3c104a5f8e8dfa1a19e))
* **runtime:** stop maps queued by the old poll from expiring a node that just re-authenticated ([#951](https://github.com/GeiserX/tailscale-rs/issues/951)) ([4334bad](https://github.com/GeiserX/tailscale-rs/commit/4334bad23a72092325888f35b7e564cc365fb359))
* **runtime:** withdraw the tunnel on the next map after the clock passes the self key expiry ([#938](https://github.com/GeiserX/tailscale-rs/issues/938)) ([37ad34d](https://github.com/GeiserX/tailscale-rs/commit/37ad34d1ef29632a94a819062e9c78fa063cc505))
* **serve:** accept exactly 64 KiB of early upgrade data, reject only more ([2712fcc](https://github.com/GeiserX/tailscale-rs/commit/2712fcc5e69b1f18b4a9891f397e74d76a3d0d9c))
* **serve:** accept the blank line after 64 chunked trailer fields ([aa40820](https://github.com/GeiserX/tailscale-rs/commit/aa408206845bbbae29087fd2fc820c9a8df3a6fa))
* **serve:** derive proxy identity from the overlay caller ([#867](https://github.com/GeiserX/tailscale-rs/issues/867)) ([fe98908](https://github.com/GeiserX/tailscale-rs/commit/fe9890863eb19a9d50759c63ea272b208eac0415))
* **serve:** free the port slot when an upgrade client closes after sending early bytes ([#943](https://github.com/GeiserX/tailscale-rs/issues/943)) ([67bbba4](https://github.com/GeiserX/tailscale-rs/commit/67bbba4c3e460ea6f9360754e4dd083d32dc2ee5))
* **serve:** relay interim heads and refuse bad answers on an upgrade ([ba1fe20](https://github.com/GeiserX/tailscale-rs/commit/ba1fe209be2c1d05321f2244eb6e3334a7d87160))
* **service:** advertise real TCP ports on listen_service so control learns hosted services ([#929](https://github.com/GeiserX/tailscale-rs/issues/929)) ([3e9b7c0](https://github.com/GeiserX/tailscale-rs/commit/3e9b7c008efab2ad11464c4e2601301730e72920))
* **service:** keep earlier listener drop callbacks and fail TUN listen_service early ([b936d35](https://github.com/GeiserX/tailscale-rs/commit/b936d354ab315bb9e9442b300517240082062fde))
* **service:** send Hostinfo update when hosted services change ([356b79b](https://github.com/GeiserX/tailscale-rs/commit/356b79b615e6245268026588fd29f7bedb06aa42))
* **ssh:** cancel channel init/events on close and keep shell deadline until exit ([3417761](https://github.com/GeiserX/tailscale-rs/commit/341776117f8ac4ad6e92b04f66c7fba518f0d5bb))
* **ssh:** cap held check slots and accept any https delegate host ([#889](https://github.com/GeiserX/tailscale-rs/issues/889)) ([76a67d1](https://github.com/GeiserX/tailscale-rs/commit/76a67d1acb6fb8deab73040e1225676270a1e74d))
* **ssh:** enforce positive sessionDuration limits in ShellHandler ([#891](https://github.com/GeiserX/tailscale-rs/issues/891)) ([db5ec9f](https://github.com/GeiserX/tailscale-rs/commit/db5ec9fdb705006061de1951c5ab134c5ed5d052))
* **ssh:** never signal a shell PID after it has been reaped ([8d535e4](https://github.com/GeiserX/tailscale-rs/commit/8d535e4395b8438e616bcc920dd2e050a299a4e7))
* **ssh:** preserve initial rule recording config across holdAndDelegate ([#888](https://github.com/GeiserX/tailscale-rs/issues/888)) ([39e343d](https://github.com/GeiserX/tailscale-rs/commit/39e343df422dfe35b7d78c2bc5dbabd5af92095d))
* **ssh:** re-evaluate SSH policy after held checks and on channel open ([#892](https://github.com/GeiserX/tailscale-rs/issues/892)) ([becae3c](https://github.com/GeiserX/tailscale-rs/commit/becae3c0962fe0d300acdffdc0b92253ac8bbfd3))
* **ssh:** recheck policy against control's final action, not the inherited copy ([d752bdd](https://github.com/GeiserX/tailscale-rs/commit/d752bdd54861ceaad5d32b9c0882c07c0b672011))
* **ssh:** refuse a delegate URL with a leading or trailing space ([83447e3](https://github.com/GeiserX/tailscale-rs/commit/83447e313508fa39a4ed21c0eabea8df737bbcf1))
* **tka:** compact AUM history after sync so chains over 2000 AUMs keep syncing ([#876](https://github.com/GeiserX/tailscale-rs/issues/876)) ([19ca67e](https://github.com/GeiserX/tailscale-rs/commit/19ca67e0a140b4cc2473b885db9485ec4bc256df))
* **tka:** keep a compaction at an unchanged head and never advertise an unstorable head ([115bbef](https://github.com/GeiserX/tailscale-rs/commit/115bbefa84687e0b8be1fa9455564472fc2b0d6c))
* **tka:** only compact to an anchor the stored chain can replay from ([e42e91e](https://github.com/GeiserX/tailscale-rs/commit/e42e91e9d3e390d8aaf829e878f5a0f772edb1b6))
* **tka:** persist disallowed state IDs so force-disabled locks do not re-bootstrap ([#901](https://github.com/GeiserX/tailscale-rs/issues/901)) ([9b82590](https://github.com/GeiserX/tailscale-rs/commit/9b825906497f7aaa5836270c12600b99bdf3f510))
* **tka:** verify control AUMs against parent state before storing them ([#878](https://github.com/GeiserX/tailscale-rs/issues/878)) ([57d06c2](https://github.com/GeiserX/tailscale-rs/commit/57d06c237fdccf18e6a13e423dc41c94ffedf053))
* **ts_control:** move expired_view doc comment and #[must_use] onto expired_view ([5096476](https://github.com/GeiserX/tailscale-rs/commit/50964760c0dfee6676171c4be9854a08b3135a97))
* **ts_control:** register full_1000_peers and full_5000_peers in FIXTURE_NAMES ([27a4498](https://github.com/GeiserX/tailscale-rs/commit/27a44981ebccf345506ca3b59ce313a53a432271))
* **ts_host_net:** restore displaced committed throws atomically on rollback ([af906c6](https://github.com/GeiserX/tailscale-rs/commit/af906c6cfc2282746b7cb04f62b1cc678d4ae39b))
* **ts_runtime:** keep expiry wake when Tailnet Lock blocks automatic reauth ([8b82f33](https://github.com/GeiserX/tailscale-rs/commit/8b82f33f344b6c363de1aafa8778f7be156a557e))
* **ts_runtime:** unify bounded-backoff retry invariant for route and DNS failures ([f823c6e](https://github.com/GeiserX/tailscale-rs/commit/f823c6eaf7c2e21509441bef5f3c67deb47fa1b0))
* **tsnet,runtime,forwarder:** address PR [#967](https://github.com/GeiserX/tailscale-rs/issues/967) review findings ([fe9ffef](https://github.com/GeiserX/tailscale-rs/commit/fe9ffef4cc220922e22360fe732805719eda7f2b))
* **tunnel:** stop sending reactive keepalives after authenticated replies ([#896](https://github.com/GeiserX/tailscale-rs/issues/896)) ([4fd1cd0](https://github.com/GeiserX/tailscale-rs/commit/4fd1cd0727581af688a72479872e8024c3f9b0c2))


### Performance Improvements

* **magicsock:** update UDP send counters once per successful batch ([#942](https://github.com/GeiserX/tailscale-rs/issues/942)) ([3dc6853](https://github.com/GeiserX/tailscale-rs/commit/3dc6853f7b9d633fff9bd6292507c862428d5eee))
* **runtime:** build withdrawn host route set directly without peer fold ([2b5f8a5](https://github.com/GeiserX/tailscale-rs/commit/2b5f8a5707db5f9bd099dacd247557543d202516))

<!-- changelog.d -->
### Change details

* **runtime:** A map that does not restate the self node now judges the retained self key, as Go
  judges it on every netmap. After the wall clock steps past the key's expiry, the next map
  withdraws the tunnel instead of waiting for the expiry timer.
* **runtime:** In TUN mode, a failed host route update on a running device no longer removes
  the host routes. The previous routes stay, so an exit node's default routes keep internet
  traffic in the tunnel instead of letting it follow the uplink, and the next peer update or
  link change applies the routes again. Before, the first failure removed every route and no
  later update installed them again. Route programming at device start still tears down on
  failure.
* **host_net:** Restore an overwritten Linux throw route when a required route update fails and rolls back. If the rollback cannot delete the TUN route that replaced it, the throw comes back on a later update once that route is gone.
* **host_net:** On Linux, a `HostRoutes` prefix that is in `local_routes` and also in `routed` or `lan_routes` now installs only the TUN route, with no throw route. Repeated applies no longer switch it between the two, and teardown deletes exactly the TUN route.
* **runtime (TUN):** While the node key is expired, re-authenticating or the node is removed, the TUN
  mode now also removes its host routes and host DNS, as Go does, and restores them when the node
  recovers. Traffic, exit-node traffic included, follows the host's own routes until then. If the
  routes fail to come back, host DNS stays withdrawn until they do, so the host never points at a
  resolver it cannot reach.
* **serve:** A WebSocket or other upgrade request through a Serve proxy now ends when the client
  closes, even after the client sent bytes early, so a silent backend no longer holds the port's
  connection slot. A client that sends more than 64 KiB before the backend answers is disconnected.
* **exit_node:** The exit-node example now saves node-key changes accepted by control to `keys.json`,
  so restarting uses the new key. Use a dedicated, writable local `--state-dir`. The runner holds
  `keys.lock` there and refuses linked identity files or a second runner using the same directory.
  On Unix, remove group and other write permission from the directory before starting.
* **runtime, exit_node:** On Linux and macOS, the userspace exit-node example built with the
  `network-monitor` feature now recovers direct paths and refreshes the implicit host DNS
  resolver automatically. An explicit `--exit-dns` stays fixed.
  `Device::set_exit_node_dns` updates the host resolver for new redirected DNS flows and
  peerAPI DoH requests without restarting the device. Existing flows keep their sockets.
* **control / tunnel / runtime:** Parse `Retry-After` headers immediately with a bounded body read timeout, sample `Instant::now()` after authentication in `recv_transport_data`, add `ExpiryManager::is_expired` to avoid cloning `Node` in the dataplane, add 1,000- and 5,000-peer netmap decode benchmark fixtures, and tighten retry-bit and self-expiry timer test assertions.
* **host-net, runtime:** In TUN mode, MagicDNS becomes the primary host resolver on Linux and macOS when control sends global resolvers or the exit node handles DNS, and keeps the search domains. An exit node's DNS proxy now also answers names when control sends no resolver.
  Embedders that drive `ts_host_net` directly ask for a primary resolver with a
  `ts_host_net::PRIMARY_RESOLVER_DOMAIN` entry in `HostDns::match_domains`; an empty scope still
  withdraws.
* **runtime:** The runtime now checks each peer's capability version and the
  `disable-hybrid-handshakes` attribute when selecting the WireGuard handshake.
  Both peers must declare version 152 or later to use a hybrid handshake.
  This release still declares 125, so all runtime handshakes remain classic.
* **control:** With the opt-in network monitor on, the control client now stops while the host has no
  usable network. When the monitor reports the link offline, the client drops its map poll, any
  registration or non-streaming update in flight and any reconnect wait, and starts no new map poll,
  registration or update until the link returns, instead of retrying against a down link on a
  growing backoff. A login goal is kept, and the poll restarts at once when the link is back. Logout
  still runs. A node that boots with no network still fails to start, and a link change during
  start-up is not applied. `ControlHandle::set_paused` and `ControlHandle::link_paused` are new.
* **control:** A submitted login now keeps its new node key separate until control returns an answer
  without an error, signature request, expiry or auth URL. Even an authorized machine can have a
  pending URL. A pending URL retains the trial key, a rejection discards it, and an approval wait
  without a URL commits it. On `NodeKeyExpired` the client can generate one new key per login.
  A further expiry fails with `InternalErrorKind::NodeKeyExpired` and retries with backoff.
* **host_net:** On macOS, a route the system refuses is now treated as a failure. `route(8)`
  exits 0 when it cannot add a route that already exists, so such a route was recorded as ours.
  Removing it later deleted the route that was there first, such as the LAN route of Wi-Fi or
  Ethernet. A refused LAN route now stays local; a refused tunnel route fails the apply.
* **magicsock:** On Apple platforms, the opt-in connected UDP send path now updates its
  packet and byte counters once per batch. A partial send counts only the datagrams sent.
  The existing per-packet fallback still accounts for retries.
* **derp:** Close DERP connections whose local address left the default-route interface on rebind, redial the home region at once, and drop surviving connections that do not answer a 3 s DERP ping.
* **magicsock:** Trigger a throttled (at most once per 5 s) socket rebind and re-probe on `EPIPE`, `ENOTCONN`, `EPERM` write errors and `EBADF`/`ENOTSOCK` read errors, and run a `ReSTUN` when an established DERP connection breaks on receive.
* **control, runtime, facade:** Setting `advertise_app_connector = true` is now rejected before any
  request is sent to control with `ConfigError::AppConnectorUnsupported` (`Error::InvalidConfig` on
  `ts_control` and `tailscale`, `ErrorKind::InvalidConfig` on `ts_runtime`). Register and map
  requests never advertise `HostInfo.AppConnector = true` and always send explicit `false`.
  Clients built on this engine cannot reach conn25 (`magicip`) apps either, matching Go `tsnet`.
  Breaking: `ts_control::Error`, `ts_runtime::ErrorKind`, and `tailscale::Error` have a new
  `InvalidConfig` variant, and configurations with `advertise_app_connector = true` now fail
  validation instead of advertising an unimplemented app connector.
* **Serve:** HTTP proxies now replace caller-supplied identity headers with verified peer details and close after one request. WebSocket upgrades and chunked uploads still pass through.
* **tka:** Compact old Tailnet Lock AUM history after each sync using Go's defaults (24 AUMs and 14 days), advancing the stored anchor to a recent checkpoint so chains longer than 2000 AUMs keep syncing.
* **tka:** Verify every AUM from control against its parent state before storing it in `MemAumStore`, refusing the whole sync batch on orphan, unsigned, badly signed, or state-invalid AUMs.
* **host_net, runtime:** In TUN mode, an exit node now captures IPv6 as well as IPv4. `::/0`
  goes into the TUN, split as `::/1` and `8000::/1`, whenever an exit node is configured, and
  `exit_node_allow_lan_access` now takes effect. When it is `false`, the host's LAN subnets are
  routed into the TUN. When it is `true`, they stay on the local network; on Linux they become
  `throw` routes in table 52. On Linux with policy routing, IPv6 routes are installed only with
  matching `ip -6` bypass rules. If IPv6 comes up on the TUN later, those rules are added then.
  On Linux without policy routing, a LAN route no longer replaces the uplink's own route for
  that subnet. With LAN access allowed, a network change moves the LAN exception to the new
  network without waiting for a peer update.
  Breaking: `HostRoutes` has new public fields (`self_v6`, `routed_v6`, `lan_routes`,
  `lan_routes_v6`, `local_routes`, `local_routes_v6`), and `ForwarderConfig` has
  `exit_node_allow_lan_access`. A `HostRoutes` literal must set them or end with
  `..Default::default()`. A `ForwarderConfig` literal must set the new field.
  `Device::set_exit_node_allow_lan_access` and `Runtime::set_exit_node_allow_lan_access` change
  the setting at runtime.
* **runtime:** In TUN mode, serve MagicDNS over UDP and TCP on the IPv6 service address `fd7a:115c:a1e0::53` in addition to `100.100.100.100`, resetting unserved IPv6 TCP ports and validating RFC 8200 transport checksums. OS route and resolver registration for the IPv6 service address will follow in a separate change.
* **runtime:** Fail startup with `ErrorKind::UnsupportedInTunMode` when a TUN configuration sets `peerapi_port`.
  Remove `peerapi_port` from TUN configs, or switch to netstack mode to run PeerAPI.
* **runtime:** Report a failed TUN host route update in `Status::health` until the next update
  succeeds, as Go reports router health. A route that cannot be deleted counts as a failure too:
  `HostNet::apply_routes` returns the new `HostNetError::RouteCleanup` with the new routes in place,
  and the next update deletes the old route again.
  Breaking: `HostNetError` has a new variant, so an exhaustive `match` on it needs a new arm.
<!-- /changelog.d -->

## [0.67.0](https://github.com/GeiserX/tailscale-rs/compare/v0.66.0...v0.67.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **control:** keep unknown ping types from ending map polls ([#870](https://github.com/GeiserX/tailscale-rs/issues/870))

### Features

* **runtime:** withdraw the tunnel while the key is expired or the node is removed ([#864](https://github.com/GeiserX/tailscale-rs/issues/864)) ([a557c17](https://github.com/GeiserX/tailscale-rs/commit/a557c172f3e08c329b9967c905b88dfcd67fb728))


### Bug Fixes

* **control:** keep unknown ping types from ending map polls ([#870](https://github.com/GeiserX/tailscale-rs/issues/870)) ([193bdc9](https://github.com/GeiserX/tailscale-rs/commit/193bdc950fa2737444f5cbb2f425f695b348f7c7))
* **dial:** honor address family and reject placeholder IPs when dialing ([#868](https://github.com/GeiserX/tailscale-rs/issues/868)) ([be5df41](https://github.com/GeiserX/tailscale-rs/commit/be5df4156e232e22bd8dcf6df2e878e91d24fd3a))
* **netstack:** never pick service or VIP IPs as outbound dial sources ([#874](https://github.com/GeiserX/tailscale-rs/issues/874)) ([a4948c2](https://github.com/GeiserX/tailscale-rs/commit/a4948c2ed1b866294bae2d001e5b88eb0cfc8d22))
* **runtime:** reconcile TUN host DNS on updates, expiry, and link changes ([#869](https://github.com/GeiserX/tailscale-rs/issues/869)) ([2301116](https://github.com/GeiserX/tailscale-rs/commit/2301116014d49c64e92f5c0bef39a7181ccb307c))
* **runtime:** withdraw TUN host DNS at self-key expiry and gate the link-change reapply ([842248c](https://github.com/GeiserX/tailscale-rs/commit/842248cf77475944fc95eeba40fe41a9acedef30))

<!-- changelog.d -->
### Change details

* **dial:** Select IPv4 or IPv6 addresses by network family when dialing named peers, ignore unspecified placeholders (`0.0.0.0` / `::`), unmap IPv4-mapped IPv6 literals, and enforce `enable_ipv6` and assigned source IPs in `tcp_connect`, `dial`, `dial_udp`, and `listen_packet`. The netstack interface no longer gets the `0.0.0.0` / `::` placeholder of an unassigned family.
* **runtime:** The tunnel is withdrawn while this node's key is expired, while it re-authenticates
  automatically, and while control reports the node removed. Every tunnel peer and every outbound
  route is dropped, so once the withdrawal is applied no tunnel packet is encrypted for or accepted
  from a peer (a packet already handed to UDP or DERP may still leave). A login URL on a live key
  leaves the tunnel up. The runtime also judges its own key's expiry on a timer, so a key that
  expires between two maps withdraws the tunnel without waiting for control. Only a control map
  that carries a live self node restores the tunnel, under the key that map names. A peer whose
  key expired while a snapshot waited is no longer installed from it.
* **runtime:** Reconcile TUN host DNS on control updates, preference changes, key expiry, and major link changes, and report apply failures in status health.
* **control:** A ping request with a ping type this client does not know no longer ends the map
  poll. Control-to-node (c2n) pings are answered only when `c2n` is the sole type, as in Go.
  Breaking: `PingType` adds `Unknown` and is now `#[non_exhaustive]`. Add a wildcard arm to
  exhaustive matches.
* **netstack:** Restrict automatic outbound TCP and UDP source selection to the node's own tailnet addresses so single-stack nodes fail immediately instead of dialing from `100.100.100.100` or hosted VIP service addresses.
<!-- /changelog.d -->

## [0.66.0](https://github.com/GeiserX/tailscale-rs/compare/v0.65.0...v0.66.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* **tka:** keep Tailnet Lock syncing past AUM kinds from newer Tailscale versions ([#852](https://github.com/GeiserX/tailscale-rs/issues/852))
* **control:** dial every dial-plan candidate, including DNS-only and ACE proxy ones ([#851](https://github.com/GeiserX/tailscale-rs/issues/851))
* **runtime:** resolve self for whoami and report inbound WhoIs grants ([#840](https://github.com/GeiserX/tailscale-rs/issues/840))
* **netstack:** reserve available TCP source ports and reclaim cancelled dials ([#832](https://github.com/GeiserX/tailscale-rs/issues/832))

### Features

* **taildrop:** let receivers wait for incoming files without polling ([#838](https://github.com/GeiserX/tailscale-rs/issues/838)) ([81829b9](https://github.com/GeiserX/tailscale-rs/commit/81829b9cf03ac31bec12877bb69137ca4acc4de5))


### Bug Fixes

* **control:** dial every dial-plan candidate, including DNS-only and ACE proxy ones ([#851](https://github.com/GeiserX/tailscale-rs/issues/851)) ([08e2976](https://github.com/GeiserX/tailscale-rs/commit/08e2976eebdf0878b9e33ad715ee3d245ebe7ff6))
* **control:** honor registration errors before accepting a node or requesting login ([#830](https://github.com/GeiserX/tailscale-rs/issues/830)) ([0d6cc1f](https://github.com/GeiserX/tailscale-rs/commit/0d6cc1fe5f93d70f51c9efe917bf0b1739d25d8c))
* **control:** keep a new dial plan that arrives while a control dial is in flight ([#843](https://github.com/GeiserX/tailscale-rs/issues/843)) ([3baaa84](https://github.com/GeiserX/tailscale-rs/commit/3baaa84bc846f47742aad23ae192d072bb343689))
* **control:** report unavailable c2n features instead of unknown routes ([#848](https://github.com/GeiserX/tailscale-rs/issues/848)) ([347f469](https://github.com/GeiserX/tailscale-rs/commit/347f4696a258408fe8fc7ee7b81dcd7a029fb5ee))
* **derp:** keep stalled servers and past failures from delaying reconnects ([#855](https://github.com/GeiserX/tailscale-rs/issues/855)) ([39c9b2f](https://github.com/GeiserX/tailscale-rs/commit/39c9b2fb4a32a2be2de2b82bf5d1d4e0e8564374))
* **dns:** let later DNS-over-TCP queries pass a slow forward ([#837](https://github.com/GeiserX/tailscale-rs/issues/837)) ([7f7c28e](https://github.com/GeiserX/tailscale-rs/commit/7f7c28eff5e002afa544c4d3c131e598297ca20e))
* **dns:** match forwarded replies by decoded question, and keep stale pongs from re-learning old addresses ([c65178f](https://github.com/GeiserX/tailscale-rs/commit/c65178f406370616af951a9e250f422a8163bc3d))
* **forwarder:** keep SYN gate readiness and reset budgets correct, and let peers win WhoIs ([d6f5e54](https://github.com/GeiserX/tailscale-rs/commit/d6f5e54ecb088ec5f92214a6f3492c9eea2aa0bb))
* **forwarder:** stop reporting refused TCP destinations as open ([#841](https://github.com/GeiserX/tailscale-rs/issues/841)) ([523db03](https://github.com/GeiserX/tailscale-rs/commit/523db034aabc73bcff84e956be9219c066d2007d))
* **funnel:** stop advertising Funnel once its listener closes ([#850](https://github.com/GeiserX/tailscale-rs/issues/850)) ([1e12ecc](https://github.com/GeiserX/tailscale-rs/commit/1e12ecca2ca2376ff76e6fdf9b9dfde6c85fa141))
* **host-net:** stop Linux sending every DNS query to the tailnet, and clear stale DNS settings ([#836](https://github.com/GeiserX/tailscale-rs/issues/836)) ([1984c98](https://github.com/GeiserX/tailscale-rs/commit/1984c9893a0c4726ce1ea617935adc27e7e9fee7))
* **magicsock:** recover direct paths sooner after a network change ([#853](https://github.com/GeiserX/tailscale-rs/issues/853)) ([3923fe2](https://github.com/GeiserX/tailscale-rs/commit/3923fe2a65a52b1b6c46f168b0b054ccd448f5ad))
* **netmon:** recover from link changes when monitoring is enabled ([#833](https://github.com/GeiserX/tailscale-rs/issues/833)) ([74888b0](https://github.com/GeiserX/tailscale-rs/commit/74888b0c36f0be803ae92abadd35a99cef880ddd))
* **netstack:** keep slow readers from exhausting output queue memory ([#842](https://github.com/GeiserX/tailscale-rs/issues/842)) ([8cb332d](https://github.com/GeiserX/tailscale-rs/commit/8cb332da3d5c59503ae70e7e8feabd2472ce2e82))
* **netstack:** reserve available TCP source ports and reclaim cancelled dials ([#832](https://github.com/GeiserX/tailscale-rs/issues/832)) ([f762e88](https://github.com/GeiserX/tailscale-rs/commit/f762e887dbaceece1443779700089a368b45f4b5))
* **packetfilter:** preserve overlapping ACL grants and enforce Go's port and address boundaries ([#857](https://github.com/GeiserX/tailscale-rs/issues/857)) ([e3faf95](https://github.com/GeiserX/tailscale-rs/commit/e3faf9503d222eadd1bd25e3f69e301fd7e4e6f8))
* **runtime:** align netcheck with the selected home DERP region ([#834](https://github.com/GeiserX/tailscale-rs/issues/834)) ([e249c1d](https://github.com/GeiserX/tailscale-rs/commit/e249c1dd95edb816ab2333f120704ca202e9cea4))
* **runtime:** keep link recovery safe when sockets or DNS installs fail ([cf6c767](https://github.com/GeiserX/tailscale-rs/commit/cf6c7676fda80cb5ba290361ae326ebf3106dd5b))
* **runtime:** keep the IPv4 TUN service reachable with DNS disabled ([#831](https://github.com/GeiserX/tailscale-rs/issues/831)) ([17e86a1](https://github.com/GeiserX/tailscale-rs/commit/17e86a1125a8ed117e9f5be4ce88e2f11b7bb258))
* **runtime:** prevent userspace nodes from advertising an unbound PeerAPI port ([#829](https://github.com/GeiserX/tailscale-rs/issues/829)) ([617c2eb](https://github.com/GeiserX/tailscale-rs/commit/617c2eb53b4cb150c1a8ccbc15c4a00f47246619))
* **runtime:** release MagicDNS TCP connections when clients stop reading ([#828](https://github.com/GeiserX/tailscale-rs/issues/828)) ([fda007d](https://github.com/GeiserX/tailscale-rs/commit/fda007d11e1e8ecb120f2fbb31a51f26f7bdd676))
* **runtime:** resolve self for whoami and report inbound WhoIs grants ([#840](https://github.com/GeiserX/tailscale-rs/issues/840)) ([5fdd486](https://github.com/GeiserX/tailscale-rs/commit/5fdd4865afef2d768a0f9bde66766f4f100cc4f0))
* **runtime:** suggest a permitted exit node when policy excludes the fastest ([#844](https://github.com/GeiserX/tailscale-rs/issues/844)) ([6082324](https://github.com/GeiserX/tailscale-rs/commit/608232404d58085d75ce1c3aaac918399bc6a35a))
* **ssh:** let control approve connections held by check rules ([#849](https://github.com/GeiserX/tailscale-rs/issues/849)) ([ffc6409](https://github.com/GeiserX/tailscale-rs/commit/ffc6409b49acb1d9b98a08abe70ded280fea00be))
* **ssh:** refuse unenforceable session limits and release held checks on stalled clients ([3ef7578](https://github.com/GeiserX/tailscale-rs/commit/3ef75782d40d4c5900e8ca3d82a0b93e6b3c74fc))
* **tka:** keep Tailnet Lock syncing past AUM kinds from newer Tailscale versions ([#852](https://github.com/GeiserX/tailscale-rs/issues/852)) ([7c76802](https://github.com/GeiserX/tailscale-rs/commit/7c76802237fb7f6ef636d4a66ef4327231a28cc9))
* **wire:** match Go's bytes for DNS replies, TSMP rejects and CallMeMaybe ([#854](https://github.com/GeiserX/tailscale-rs/issues/854)) ([7e9259b](https://github.com/GeiserX/tailscale-rs/commit/7e9259b0aab571e324b734189882c55dcd5aa15e))

<!-- changelog.d -->
### Change details

* **packetfilter:** Overlapping source prefixes now preserve every matching rule. The ranges `1-65535` and `0-65534` keep the excluded port closed. ICMP follows the address family's rules regardless of the listed protocols: a matching source capability opens ICMP to any destination once the rule lists a destination of that family, even outside its prefixes, while a matching source prefix still needs the destination inside one. Other portless protocols require a source prefix and all ports. The filter rejects mixed-family queries and ignores rules under the reserved `*` update key. **bart:** Exact prefix lookups ignore host bits and longest-prefix lookups return the masked route.
* **control:** c2n requests for POST /logtail/flush, POST /sockstats, the heap profiles and GET /tls-cert-status now get the answer Go gives when that feature has nothing behind it, instead of 400 unknown c2n path.
* Control: a dial plan from control is no longer dropped when it arrives while another control dial is in flight.
* **derp:** DERP now tries the next server after 1.5 s of waiting for DNS and TCP, limits setup through the key exchange to 10 s, and resets the retry delay after a working connection drops.
* Home DERP selection now honors control’s region scores. Netcheck reports the preferred region after hysteresis and keeps measured latencies unchanged.
* Control: dial-plan candidates without an IP now dial control by DNS, and ACE proxy candidates are dialed instead of skipped.
  `DialMode` gained `Dns` and is now `#[non_exhaustive]`. Update external matches to handle `DialMode::Dns` and add a wildcard arm for future variants.
* Outbound TCP dials now allocate an available source port and release cancelled connections. Low-level callers should match Connected { handle, local } or Connected { handle, .. } and handle ConnectPending and ReapCancelled in exhaustive command matches. High-level socket signatures are unchanged.
* MagicDNS closes a TCP connection if a response takes longer than 45 seconds to write, freeing its slot for another client.
* MagicDNS can answer later DNS-over-TCP queries while an earlier lookup waits on an upstream resolver.
* Correct the status and parity docs that listed exit-node DNS, expiry reauthentication, SSH session recording and facade state persistence as missing.
* Taildrop receivers can wait for incoming files without polling, and no file that lands during the wait is missed.
* The application and forwarding netstacks now drop and count excess outbound packets when their 512-packet output queues fill, keeping incoming traffic moving.
* Exit-node suggestions can now select the best permitted alternative when policy excludes the fastest node.
* **funnel:** closing a `listen_funnel` listener (dropping its receiver) now withdraws the node's Funnel advertisement (`HostInfo.IngressEnabled`) and the `/v0/ingress` route, so Funnel can be turned off without dropping the device.
* Stop Linux hosts from sending unrelated DNS queries to the tailnet link, keep tailnet short names working, and clear stale DNS settings on Linux and macOS when an empty configuration is applied.
* Opt-in network monitoring detects Linux and macOS link changes, refreshes endpoints on minor changes and rebinds after major changes with a usable default route.
* **magicsock** can probe direct paths again without waiting five seconds after a rebind and stops using paths the operating system reports as unreachable.
* Userspace nodes now bind an explicitly configured PeerAPI port before advertising it. A zero or unavailable port prevents startup. Local Taildrop inboxes still work without a listener.
* Registration now reports the rejection reason even when control also authorizes the machine or includes a login URL.
* **runtime (breaking)** — `WhoIs::cap_map` now reports inbound grants from the looked-up node to this node. Embedders must stop using it for outbound authorization. Source attributes alone no longer match grants, and unsigned peers keep only Funnel ingress. `whois` also resolves self and IPv4-mapped IPv6 addresses and leaves user ID zero without a profile.
* Tailscale SSH now follows check rules over Noise, shows approval instructions to keyboard-interactive clients and refuses malformed policy actions.
  `ChannelServer` refuses nonzero session duration limits until it can enforce them. Omitted and zero durations remain unlimited.
* Forwarded TCP connections now wait for the backend and report refused destinations as connection failures.
* **tka:** Tailnet Lock keeps applying updates after signed messages of a newer kind. Bootstrap requires a checkpoint and accepts later checkpoints. Replay checks both state IDs, CBOR decoding enforces Go's array and map limits, and sync computes outgoing updates before applying incoming ones. **Breaking API** — handle `AumKind::Unknown(u8)` in matches, use `to_u8()` for wire values and expect `Cow<'static, str>` from `as_str()`.
* IPv4 TUN devices now route the local service address even with DNS disabled. If the route cannot be installed, the TUN stays idle.
* **wire:** Match Go when decoding compressed DNS questions, enforcing the 255-byte name limit, omitting QTYPE 0 questions on errors, sending TSMP rejects and reading partial CallMeMaybe lists and zero-key Pings.
<!-- /changelog.d -->

## [0.65.0](https://github.com/GeiserX/tailscale-rs/compare/v0.64.0...v0.65.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* **runtime:** tell callers when control removes their node ([#798](https://github.com/GeiserX/tailscale-rs/issues/798))
* **runtime:** install peers only through NodeBackend, from the runner’s ordered maps ([#796](https://github.com/GeiserX/tailscale-rs/issues/796))

### Features

* **config:** let plain Device callers save a rotated identity ([#823](https://github.com/GeiserX/tailscale-rs/issues/823)) ([6d42cb6](https://github.com/GeiserX/tailscale-rs/commit/6d42cb6febc2b581f4874e1f09646255289eb255))
* **runtime, tsnet:** commit the node key control accepts, so a restart registers with it ([#821](https://github.com/GeiserX/tailscale-rs/issues/821)) ([30b76c9](https://github.com/GeiserX/tailscale-rs/commit/30b76c941e2de6d0430fd6d22a3eda3a301267d8))


### Bug Fixes

* **control:** give delayed addresses a chance on each reconnect ([#807](https://github.com/GeiserX/tailscale-rs/issues/807)) ([830cf1f](https://github.com/GeiserX/tailscale-rs/commit/830cf1f63845d9d5e68ff4f951c1c3296d67d617))
* **derp:** reconnect when a relay stops sending complete frames ([#815](https://github.com/GeiserX/tailscale-rs/issues/815)) ([9e6baa9](https://github.com/GeiserX/tailscale-rs/commit/9e6baa9211c55b45f5bf484fcfae370b325a5b80))
* **dns:** answer onion queries before upstream forwarding ([#808](https://github.com/GeiserX/tailscale-rs/issues/808)) ([90e122c](https://github.com/GeiserX/tailscale-rs/commit/90e122cbe21376df89ce44972ec84b2529435fa2))
* **dns:** echo the original question spelling in MagicDNS responses ([#805](https://github.com/GeiserX/tailscale-rs/issues/805)) ([20da9eb](https://github.com/GeiserX/tailscale-rs/commit/20da9ebc6c30fa6058bbd7fe27235e757595e31c))
* **magicsock:** keep late discovery replies from reviving stale routes ([#813](https://github.com/GeiserX/tailscale-rs/issues/813)) ([baba709](https://github.com/GeiserX/tailscale-rs/commit/baba709441a1d8fc23820eb62d1163ede89f5f27))
* **magicsock:** let a slower relay replace an expired path ([#825](https://github.com/GeiserX/tailscale-rs/issues/825)) ([f4d43e0](https://github.com/GeiserX/tailscale-rs/commit/f4d43e0fe78d54d93b8c5aba6e236a092693ea3a))
* **magicsock:** prevent late refresh replies from restoring expired relays ([#814](https://github.com/GeiserX/tailscale-rs/issues/814)) ([068a0bd](https://github.com/GeiserX/tailscale-rs/commit/068a0bd2dc24f2389a3b9103768f3e98fcc4059e))
* **magicsock:** retire relay handshake probes on the first valid reply ([714ffd8](https://github.com/GeiserX/tailscale-rs/commit/714ffd84f02d3b0c3194927f10368e959e68e0fd))
* **netcheck:** reject truncated relay latency responses ([#801](https://github.com/GeiserX/tailscale-rs/issues/801)) ([95d8528](https://github.com/GeiserX/tailscale-rs/commit/95d8528d3d1cd1603b2990851651e2f06e7112a7))
* **netmon:** let shutdown interrupt blocked event delivery ([#803](https://github.com/GeiserX/tailscale-rs/issues/803)) ([8f9b23f](https://github.com/GeiserX/tailscale-rs/commit/8f9b23fa5a0397dcf7d5fe5be8de652d6d69d973))
* **netstack:** allocate a usable local port for UDP dials ([#810](https://github.com/GeiserX/tailscale-rs/issues/810)) ([1da4174](https://github.com/GeiserX/tailscale-rs/commit/1da4174f607e3dc00c89fa5e676d7d2bc5814209))
* **netstack:** return an available port for TCP listeners bound to zero ([#818](https://github.com/GeiserX/tailscale-rs/issues/818)) ([d38e602](https://github.com/GeiserX/tailscale-rs/commit/d38e602b3440ebdad3183b09656e0a2a983251dd))
* **portmapper:** prevent delayed replies from extending mapping leases ([#827](https://github.com/GeiserX/tailscale-rs/issues/827)) ([14b88ee](https://github.com/GeiserX/tailscale-rs/commit/14b88ee345741195334fcbf55412b58a7c1dc7df))
* **portmapper:** stop republishing expired port mappings ([#800](https://github.com/GeiserX/tailscale-rs/issues/800)) ([4fff55b](https://github.com/GeiserX/tailscale-rs/commit/4fff55bdd5552a4e2c06465449078cfe4cdf4d4e))
* **release:** allow shell comments in fenced changelog examples ([f564012](https://github.com/GeiserX/tailscale-rs/commit/f56401293b2f9ed557739b55a69e53c735ca5d52))
* **router:** avoid installing the same split route twice ([#811](https://github.com/GeiserX/tailscale-rs/issues/811)) ([20fc948](https://github.com/GeiserX/tailscale-rs/commit/20fc94876e0932932ca5b13b446e0c53a513bce2))
* **router:** reinstall Linux routes removed outside the runtime ([a118933](https://github.com/GeiserX/tailscale-rs/commit/a118933b8d467479d0ab5fcaf39dc0e4042ce164))
* **router:** retry failed route deletions without interrupting replacements ([#819](https://github.com/GeiserX/tailscale-rs/issues/819)) ([89c0baf](https://github.com/GeiserX/tailscale-rs/commit/89c0baf0595ae8a590742138b6e1920c876aa3b4))
* **runtime:** rank measured exit regions ahead of missing samples ([#802](https://github.com/GeiserX/tailscale-rs/issues/802)) ([f6d1e07](https://github.com/GeiserX/tailscale-rs/commit/f6d1e07b73bb414b54c8b0fe5de6d58d2895b540))
* **runtime:** release cancelled listeners and reject dots inside DNS labels ([9b7c0d7](https://github.com/GeiserX/tailscale-rs/commit/9b7c0d7a433178f657ed9224164f976a74492353))
* **runtime:** stop slow IPN watchers before they consume stale updates ([#817](https://github.com/GeiserX/tailscale-rs/issues/817)) ([71b5cfc](https://github.com/GeiserX/tailscale-rs/commit/71b5cfc01cc3bc80543305a8cc83e4772b3d806a))
* **runtime:** tell callers when control removes their node ([#798](https://github.com/GeiserX/tailscale-rs/issues/798)) ([c11abc5](https://github.com/GeiserX/tailscale-rs/commit/c11abc514fb33ba89ead2c1f1f234c7441ea8629))
* **serve:** prevent empty mounts from handling unrelated requests ([#806](https://github.com/GeiserX/tailscale-rs/issues/806)) ([172ef7e](https://github.com/GeiserX/tailscale-rs/commit/172ef7e411966ef6092d92afd904ced6597084e9))
* **taildrop:** preserve file names during concurrent uploads ([#812](https://github.com/GeiserX/tailscale-rs/issues/812)) ([cc9b633](https://github.com/GeiserX/tailscale-rs/commit/cc9b633124b3503c61fffb880c529df783a3fdf9))
* **tsnet, portmapper:** keep rotations durable and retries active ([8abe5ae](https://github.com/GeiserX/tailscale-rs/commit/8abe5ae8fd130dca92de142b49e3a35b393ff872))
* **tunnel:** avoid persistent keepalives just after authenticated traffic ([#826](https://github.com/GeiserX/tailscale-rs/issues/826)) ([189980e](https://github.com/GeiserX/tailscale-rs/commit/189980e483a3f4d605a0748ed45d050cab4787c6))
* **tunnel:** retain queued packets through the last handshake retry ([#816](https://github.com/GeiserX/tailscale-rs/issues/816)) ([6260d83](https://github.com/GeiserX/tailscale-rs/commit/6260d8399a3b7bc5217ca270d9849676136d15b0))


### Code Refactoring

* **runtime:** install peers only through NodeBackend, from the runner’s ordered maps ([#796](https://github.com/GeiserX/tailscale-rs/issues/796)) ([8f116dc](https://github.com/GeiserX/tailscale-rs/commit/8f116dc3db12a74707d277855a854e0c6c4223ae))

<!-- changelog.d -->
### Change details

* IPN watch overflow now discards queued notifications and ends the watch, so `next()` returns `None` and existing loops stop. Use `recv()` to distinguish overflow from shutdown. When the error’s `is_lagged()` returns true, resubscribe with an initial snapshot.
* DERP connections can reconnect after 120 seconds without a complete incoming frame.
* Control reconnects retry replacement addresses and wait for delayed direct candidates before falling back to DNS.
* MagicDNS answers non-PTR queries below `.onion` locally with NXDOMAIN.
* MagicDNS preserves question and answer capitalization. Use `Name::to_canon` for case-insensitive lookup of decoded labels.
* Userspace UDP dials and packet listeners now receive an available port when binding to port zero and report their assigned address.
* Exit-node suggestions rank measured DERP regions ahead of unmeasured regions even at the maximum representable latency.
* **tunnel** Persistent keepalives now wait for a quiet interval in both directions. Receiving authenticated traffic, sending a reactive reply or exchanging rekey messages postpones the next persistent keepalive.
* **runtime, tsnet:** persist the node key control accepts after an expiry re-auth, so a restart
  registers with it instead of the key on disk, and replay a cached netmap's peers only when its self
  node carries the key the node boots with (a cache with no self node already has its peers withheld). New, additive: `Device::watch_key_state()` (a
  `tokio::sync::watch::Receiver<ts_keys::PersistState>`, the first value the start-up keys) and
  `ts_runtime::Runtime::watch_key_state()`. `tsnet::Server` writes each value to its `store` (as
  `STATE_KEY`) or atomically to `dir/STATE_FILE`. Unix files use mode `0600`. On Windows, use
  a private directory because the file inherits permissions from its parent.
  If a `Server::configure` hook replaces the machine, network-lock, node or ACME account key, persist that
  identity explicitly with `Device::watch_key_state()`. Automatic writes to the original store stop.
  `Server::close` waits, within its timeout, for the writer to handle the latest identity published
  (intermediate rotations may be coalesced, and a failed write is only logged). A second server
  in the same process using the same absolute path or shared store returns `WouldBlock` on
  startup while the first writer drains. Retry after the pending writes finish. Plain `Device` users
  of `Config::default_with_key_file` must write the values themselves. A cache whose self node has
  another node key now supplies no peers until control's first netmap (its self node, DERP map and
  home region still replay). The write is asynchronous, unlike Go's `SetPrefs`; see `PORTING.md`.
* Port mappings now renew from the gateway’s grant time, avoiding late renewal or an expired endpoint when the public address reply is delayed.
* Gateway probes and same-port socket rebinds no longer advertise expired port mappings.
* DERP latency checks reject truncated HTTPS responses before the 8 KiB read limit.
* Network monitor shutdown no longer waits for a full notification queue to drain.
* Ignore direct discovery replies after five seconds so stale paths cannot displace working relays.
* A delayed peer-relay refresh reply can no longer restore an expired path.
* A timely reply from a slower peer relay can restore connectivity after the previous relay address expires.
* Linux and macOS now install replacement TUN routes before removing old routes and retry failed route deletions.
* Avoid duplicate TUN route installation and cleanup when subnets overlap a split default or differ only in host bits.
* **config:** Plain `Device` callers can persist changes from `watch_key_state()` with
  `config::save_key_file` using the same file format as `load_key_file`, without enabling `tsnet`.
* Serve rejects empty mount points that would otherwise handle unrelated requests.
* Taildrop preserves compound extensions and advances existing filename counters when concurrent uploads would overwrite a file.
* Userspace TCP listeners can bind to port zero, report their assigned port and release cancelled reservations.
* Allow the final WireGuard handshake retry so queued packets can reach a peer that recovers during the last retry window.
<!-- /changelog.d -->

## [0.64.0](https://github.com/GeiserX/tailscale-rs/compare/v0.63.0...v0.64.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **runtime, control:** let a node that re-authenticated answer peers on its new node key without a restart ([#793](https://github.com/GeiserX/tailscale-rs/issues/793))

### Features

* **runtime, control:** let a node that re-authenticated answer peers on its new node key without a restart ([#793](https://github.com/GeiserX/tailscale-rs/issues/793)) ([591151a](https://github.com/GeiserX/tailscale-rs/commit/591151a6d0c70c8d3bc50cb14a10f7d67f6a1f68))

## [0.63.0](https://github.com/GeiserX/tailscale-rs/compare/v0.62.0...v0.63.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **runtime:** route a peer with only a confirmed peer-relay path over the relay instead of DERP, as Go does ([#784](https://github.com/GeiserX/tailscale-rs/issues/784))
* **control:** let register send a re-signed node-key signature in Go's wire form ([#773](https://github.com/GeiserX/tailscale-rs/issues/773))

### Features

* **control:** let register send a re-signed node-key signature in Go's wire form ([#773](https://github.com/GeiserX/tailscale-rs/issues/773)) ([90ebe26](https://github.com/GeiserX/tailscale-rs/commit/90ebe26e4f1fd6a9a49d16b5ad829b177fe8fb9a))
* **dataplane, runtime:** copy retried hybrid handshakes to DERP, so a direct path that drops large packets cannot stall the handshake ([#769](https://github.com/GeiserX/tailscale-rs/issues/769)) ([3d43e51](https://github.com/GeiserX/tailscale-rs/commit/3d43e5153e30315572ebcfb9b0ced1ab9fcad1ae))
* **tunnel:** let the node key change in place, as wireguard-go's SetPrivateKey does ([#771](https://github.com/GeiserX/tailscale-rs/issues/771)) ([d9c9422](https://github.com/GeiserX/tailscale-rs/commit/d9c942290a3827cdc41179e93d817d542c6f3ec0))


### Bug Fixes

* **check:** keep a scoped bin/check run to the crates it names ([#768](https://github.com/GeiserX/tailscale-rs/issues/768)) ([ecde6d4](https://github.com/GeiserX/tailscale-rs/commit/ecde6d44fdc7ae983ed8b5160f574698a71c0a36))
* **control:** read Go's zero KeyExpiry as no expiry, so peers that never expire stay reachable ([#788](https://github.com/GeiserX/tailscale-rs/issues/788)) ([b4ed261](https://github.com/GeiserX/tailscale-rs/commit/b4ed261105426f33162b04c9117ae6aa73385003)), closes [#787](https://github.com/GeiserX/tailscale-rs/issues/787)
* **runtime:** admit the next map whole after an admission below the expiry clock floor ([#783](https://github.com/GeiserX/tailscale-rs/issues/783)) ([42e2800](https://github.com/GeiserX/tailscale-rs/commit/42e2800d629a24cd5bfc7b771ca3978c74b7e9e2))
* **runtime:** filter the held Tailnet Lock maps with the genesis chain when the first sync fails after its bootstrap ([#785](https://github.com/GeiserX/tailscale-rs/issues/785)) ([41a6173](https://github.com/GeiserX/tailscale-rs/commit/41a617309e8f2465a683184e07baf316ead08b4f)), closes [#781](https://github.com/GeiserX/tailscale-rs/issues/781)
* **runtime:** hold a lock-on map until the first Tailnet Lock sync ends, so unsigned peers never get in ([#780](https://github.com/GeiserX/tailscale-rs/issues/780)) ([a1fa92a](https://github.com/GeiserX/tailscale-rs/commit/a1fa92ae62fe943939c601b50ac9689303956d34)), closes [#752](https://github.com/GeiserX/tailscale-rs/issues/752)
* **runtime:** keep only a new session's profiles when a held map merges into its first map ([#780](https://github.com/GeiserX/tailscale-rs/issues/780)) ([0dcb872](https://github.com/GeiserX/tailscale-rs/commit/0dcb8720033f041e05af794eda0b62285e19fa60))
* **runtime:** merge the maps held for the first lock sync, and say what the hold waits for ([#780](https://github.com/GeiserX/tailscale-rs/issues/780)) ([a8ee65c](https://github.com/GeiserX/tailscale-rs/commit/a8ee65c840830fd8c6bc88c07c0668d7ab3951c2))
* **runtime:** refuse a Taildrop send to a peer a netmap withdrew, since its old address may now be another node's ([#779](https://github.com/GeiserX/tailscale-rs/issues/779)) ([ba03f76](https://github.com/GeiserX/tailscale-rs/commit/ba03f76eb941f872a98697bf1759420d6b44d68f)), closes [#774](https://github.com/GeiserX/tailscale-rs/issues/774)
* **runtime:** remove stale Tailnet-Lock chain stages so crashes cannot block every chain write ([#777](https://github.com/GeiserX/tailscale-rs/issues/777)) ([ceb3940](https://github.com/GeiserX/tailscale-rs/commit/ceb39408c1d868e8c13ba56f3644610993f5bd49)), closes [#757](https://github.com/GeiserX/tailscale-rs/issues/757)
* **runtime:** route a peer with only a confirmed peer-relay path over the relay instead of DERP, as Go does ([#784](https://github.com/GeiserX/tailscale-rs/issues/784)) ([727f0e3](https://github.com/GeiserX/tailscale-rs/commit/727f0e3a30056def7f8ae2c9338862de210ebb5a))
* **runtime:** sweep only the chain writer's own stages, and say only the first write failed ([#777](https://github.com/GeiserX/tailscale-rs/issues/777)) ([46a1a40](https://github.com/GeiserX/tailscale-rs/commit/46a1a40f333939155156317dbddba7b487a2528f))
* **tunnel:** cap huge keepalive intervals instead of panicking, and watch staged data for a reply ([#778](https://github.com/GeiserX/tailscale-rs/issues/778)) ([a188868](https://github.com/GeiserX/tailscale-rs/commit/a188868c57782d23f5f8d0253583dbd4b2d109ee)), closes [#764](https://github.com/GeiserX/tailscale-rs/issues/764) [#766](https://github.com/GeiserX/tailscale-rs/issues/766)
* **tunnel:** take the new private key alone, and report no session a key change left unable to send ([#771](https://github.com/GeiserX/tailscale-rs/issues/771)) ([faa2185](https://github.com/GeiserX/tailscale-rs/commit/faa2185514800ba0fb118630b5d1f061a74c80c4))


### Performance Improvements

* **runtime:** install a patch-only map frame in place, as Go's map session does, to cut its cost 1.5-1.9x ([#783](https://github.com/GeiserX/tailscale-rs/issues/783)) ([7b024df](https://github.com/GeiserX/tailscale-rs/commit/7b024df484c0a7b1304125b0bce4ac0aa36181a4)), closes [#758](https://github.com/GeiserX/tailscale-rs/issues/758)

## [0.62.0](https://github.com/GeiserX/tailscale-rs/compare/v0.61.0...v0.62.0) (2026-12-10)


### ⚠ BREAKING CHANGES

* **control, tka:** decode node key signatures from their wire form, so Tailnet Lock admits the peers control signed ([#760](https://github.com/GeiserX/tailscale-rs/issues/760)) ([9a9e6e2](https://github.com/GeiserX/tailscale-rs/commit/9a9e6e284fa7866abb4e10c39c1a8bd8c5003a60))
  * `ts_control_serde::MarshaledSignature` is now a `Vec<u8>` of the decoded bytes. It was a borrowed `&[u8]` of the JSON text.
  * `ts_tka::Authority::node_key_authorized`, `Authority::node_key_authorized_with_details`, `NodeKeySignature::sign_direct`, `NodeKeySignature::sign_rotation` and `ts_tka::resign_nks` take the node key as `&[u8; 32]` (was `&[u8]`). They name it in Go's binary form (`np` and the 32 key bytes) themselves, so a `resign_nks` caller passes the raw 32-byte key.
  * `NodeKeySignature::pubkey` holds a node key in Go's binary form.
  * A signature made earlier by `sign_direct` or `sign_rotation` from a raw 32-byte key no longer verifies (`TkaError::NodeKeyMismatch`). Make it again.
  * New: `ts_control::ExpiryManager::flag_expired_peer_without_restore`. Under an active lock, the expiry pass never restores a key.
* **runtime:** give a peer a fresh PeerId when its node key or control node ID changes ([#765](https://github.com/GeiserX/tailscale-rs/issues/765)) ([d194f94](https://github.com/GeiserX/tailscale-rs/commit/d194f944b3f91caff1f6f4e7e7d419862c3dcf74))
  * `ts_runtime::peer_tracker::PeerDb::upsert` identifies a row by control node ID and node key, not by stable ID, and takes the node as control sent it. A new node key under a stored node ID gets a fresh `PeerId` and replaces the row. Two node IDs that share a stable ID are two rows.
  * `PeerByStableId` answers the row with the higher control node ID when two rows share a stable ID.
  * `ts_control::ExpiryManager` keys its expiry memo by node ID and stable ID, not by stable ID alone.
  * New: the `ts_runtime::peer_tracker::PeerByControlId` message.

## [0.61.0](https://github.com/GeiserX/tailscale-rs/compare/v0.60.3...v0.61.0) (2026-12-10)


### ⚠ BREAKING CHANGES

* **control:** fold maps as Go does and store the lock chain apart, so cache resets keep it ([#740](https://github.com/GeiserX/tailscale-rs/issues/740)) ([78098da](https://github.com/GeiserX/tailscale-rs/commit/78098da37d90640569a1dc03aa4070ff799b1889)), closes [#723](https://github.com/GeiserX/tailscale-rs/issues/723) [#724](https://github.com/GeiserX/tailscale-rs/issues/724) [#725](https://github.com/GeiserX/tailscale-rs/issues/725) [#727](https://github.com/GeiserX/tailscale-rs/issues/727). Code that uses these APIs must change:
  * `ts_runtime::ErrorKind` and `tailscale::Error` have a new variant, `ProfileBusy`. An exhaustive match must handle it.
  * `MapChange::Frame` is renamed to `MapChange::Rebuild`. It carries the whole folded map (`ts_control::FoldedMap`), read through `ts_control::NetmapView`. `PeerUpdate` has a new variant, `Rebuild`.
  * `ts_control::Node` has a new public field, `extra` (`NodeExtra`, the rest of Go's `tailcfg.Node`). Code that builds a `Node` with a struct literal must set it, for example to `Default::default()`. `ts_control_serde::HostInfo` has a new public field, `raw`, which a struct literal must set too.
  * `NetmapCacheWriter::bind_owner` is new. It ties the cache I/O to the owner of the profile directory, so a write still queued after a timed-out shutdown never lands in a directory another runtime holds. An unbound writer works as before.
  * `NetmapCache::store_tka_chain` and `NetmapCache::discard_tka_chain` are removed. Only the runtime writes the Tailnet Lock chain, under its profile lock.
  * `MapResponse::health`, `DerpMap::regions` and `HomeParams::region_score` are now `Option`s, `None` for Go's `nil`.
  * The four-argument `connect` no longer fills the per-frame fields of its updates (`session_handle`, `seq`, `ping`, `pop_browser_url`, `dial_plan` and `control_time` are empty). Each update carries the DERP map, DNS configuration and SSH policy, empty when the map has none.

### Bug Fixes

* **deps:** clear RUSTSEC-2026-0662 so the advisory audit passes again ([#763](https://github.com/GeiserX/tailscale-rs/issues/763)) ([b5d4e53](https://github.com/GeiserX/tailscale-rs/commit/b5d4e53521f6857426eb948c880fcab9e3be3bc9))
* **runtime:** withdraw a node key from its old tunnel peer before another peer claims it ([#748](https://github.com/GeiserX/tailscale-rs/issues/748)) ([3482d5c](https://github.com/GeiserX/tailscale-rs/commit/3482d5c1761db053f608e8d5044f2bb34562670d))
* **tunnel:** keep a peer's keypairs in wireguard-go's three slots under one owner ([#754](https://github.com/GeiserX/tailscale-rs/issues/754)) ([2788b7d](https://github.com/GeiserX/tailscale-rs/commit/2788b7dc387f81f03d52983d66f2e12912ce4ad9))
* **tunnel:** stop a cancelled peer timer from firing in the same dispatch batch ([#739](https://github.com/GeiserX/tailscale-rs/issues/739)) ([bbcd4cd](https://github.com/GeiserX/tailscale-rs/commit/bbcd4cd7871d2525f8e2dcfc06ba6e5a74ccf5cd))

## [0.60.3](https://github.com/GeiserX/tailscale-rs/compare/v0.60.2...v0.60.3) (2026-12-09)


### Bug Fixes

* **control:** start a fresh map session after a refused frame and keep cache I/O off the tracker ([#743](https://github.com/GeiserX/tailscale-rs/issues/743)) ([6a67644](https://github.com/GeiserX/tailscale-rs/commit/6a676449f765d60b3495d104bcb2261c5d73d4e5)), closes [#715](https://github.com/GeiserX/tailscale-rs/issues/715) [#716](https://github.com/GeiserX/tailscale-rs/issues/716) [#726](https://github.com/GeiserX/tailscale-rs/issues/726)
* **runtime:** make the Tailscale service IPs behave as in Go in TUN mode ([#742](https://github.com/GeiserX/tailscale-rs/issues/742)) ([bc5a324](https://github.com/GeiserX/tailscale-rs/commit/bc5a3245ffe09e93a71d2172fdfcbe3426e2c396)), closes [#719](https://github.com/GeiserX/tailscale-rs/issues/719) [#720](https://github.com/GeiserX/tailscale-rs/issues/720) [#721](https://github.com/GeiserX/tailscale-rs/issues/721) [#722](https://github.com/GeiserX/tailscale-rs/issues/722)

## [0.60.2](https://github.com/GeiserX/tailscale-rs/compare/v0.60.1...v0.60.2) (2026-12-09)


### Bug Fixes

* **tunnel:** drop a peer's handshake initiations sent within 20 ms of the last one accepted ([2651dfd](https://github.com/GeiserX/tailscale-rs/commit/2651dfd3ed113b8e0a8e6a014715e2e6c365367c)), closes [#718](https://github.com/GeiserX/tailscale-rs/issues/718)
* **tunnel:** keep rejected WireGuard datagrams out of warning and error logs ([9aebcab](https://github.com/GeiserX/tailscale-rs/commit/9aebcab08859c81c983a934410785ee767182604)), closes [#717](https://github.com/GeiserX/tailscale-rs/issues/717)

## [0.60.1](https://github.com/GeiserX/tailscale-rs/compare/v0.60.0...v0.60.1) (2026-12-08)


### Bug Fixes

* **deps:** clear RUSTSEC-2026-0649/0650 by moving serde_json to 1.0.157 ([5b1f5c0](https://github.com/GeiserX/tailscale-rs/commit/5b1f5c07bcf198bb2889f3922575817afb8a9c2f))

## [0.60.0](https://github.com/GeiserX/tailscale-rs/compare/v0.59.1...v0.60.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* **control:** stop losing control updates when a consumer falls behind ([#729](https://github.com/GeiserX/tailscale-rs/issues/729))

### Features

* **tka:** port Go's ResignNKS so a rotated node key can carry its tailnet-lock signature forward ([#728](https://github.com/GeiserX/tailscale-rs/issues/728)) ([8e61dd0](https://github.com/GeiserX/tailscale-rs/commit/8e61dd03198b54a118e2c513f2bde4fd1aa973a4))


### Bug Fixes

* **control:** stop losing control updates when a consumer falls behind ([#729](https://github.com/GeiserX/tailscale-rs/issues/729)) ([fe044d2](https://github.com/GeiserX/tailscale-rs/commit/fe044d22426231c5a8e0d37e49cc1419a86207da))

## [0.59.1](https://github.com/GeiserX/tailscale-rs/compare/v0.59.0...v0.59.1) (2026-12-05)


### Bug Fixes

* **runtime:** stop service-IP packets leaking to an exit node in TUN mode and cap DNS-over-TCP at 4096 bytes ([#711](https://github.com/GeiserX/tailscale-rs/issues/711)) ([992543c](https://github.com/GeiserX/tailscale-rs/commit/992543cfb90d2a50100f87c73be2fc729ffbe321))

## [0.59.0](https://github.com/GeiserX/tailscale-rs/compare/v0.58.10...v0.59.0) (2026-12-05)


### Features

* **control:** a netmap aggregate that folds deltas, self and misc updates like Go's netmapcache (capver 135/149) ([88e2cb7](https://github.com/GeiserX/tailscale-rs/commit/88e2cb702a179f3e551621c9e061094cbc6a1300))
* **control:** a netmap aggregate that folds deltas, self and misc updates like Go's netmapcache (capver 135/149) ([#704](https://github.com/GeiserX/tailscale-rs/issues/704)) ([1daadaa](https://github.com/GeiserX/tailscale-rs/commit/1daadaa810452a69168f68f9a7697dcca29e9916))
* **control:** advertise Hostinfo.RemoteConfig when the pref is on and a LocalAPI is installed (capver 142) ([0f6c57f](https://github.com/GeiserX/tailscale-rs/commit/0f6c57fe56e51793249c81db5ce9d686d11992b9))
* **control:** carry the self node's StableTailnetID into Status (capver 148) ([f3712a8](https://github.com/GeiserX/tailscale-rs/commit/f3712a8c6f903fe21518a12e0fd9b6b6343c4efd))
* **control:** honour 429/503 Retry-After on register, map and lite updates (capver 137, 147) ([a27d3b8](https://github.com/GeiserX/tailscale-rs/commit/a27d3b86a8a38957a2aff171e0b82ac8a988a0ab))
* **control:** answer c2n /debug/netmap, /debug/health and /debug/rejects with Go tsnet's 400 unknown c2n path (capver 127, 128, 146) ([4c4289e](https://github.com/GeiserX/tailscale-rs/commit/4c4289e2176065b653b05f4f0d7543baeddfebc9))
* meet capability versions 127 to 150 as Go's tsnet does, and write the netmap cache from the installed netmap ([#710](https://github.com/GeiserX/tailscale-rs/issues/710)) ([02b0e23](https://github.com/GeiserX/tailscale-rs/commit/02b0e23afe99247724256117ca1958107fd19d7f))
* **tunnel:** hybrid post-quantum WireGuard handshake (ML-KEM-768), off by default ([#696](https://github.com/GeiserX/tailscale-rs/issues/696)) ([e54982a](https://github.com/GeiserX/tailscale-rs/commit/e54982a9abcce2fa9989a1c349a3ac2b3c1013cf))


### Bug Fixes

* **control-serde:** apply every nonzero PeerChange Cap, as Go does ([bedab33](https://github.com/GeiserX/tailscale-rs/commit/bedab333f50058ebef29ed28c4d01885878f4382))
* **control-serde:** decode the hwattest fields as Go's encoding/json does; omit a Go zero time; test app-connector state across reconnects; review 62 ([13713a7](https://github.com/GeiserX/tailscale-rs/commit/13713a766e0d360299cc16bf001c5bf3de798ed9))
* **control-serde:** read a null DERPRegion as no change, as Go does (layer of [#700](https://github.com/GeiserX/tailscale-rs/issues/700)) ([65b7757](https://github.com/GeiserX/tailscale-rs/commit/65b775782132a74a73feb84f7ea68554d156ec05))
* **control-serde:** read a null signature-array element as 0, as Go does; name every fallback-only timestamp form; review 62 round 2 ([69d99b9](https://github.com/GeiserX/tailscale-rs/commit/69d99b901a253b7b3797c31459d08362f1809e59))
* **control-serde:** read an absent node Cap as 0, as Go does; transcribe capability versions 134-152 ([9d6320f](https://github.com/GeiserX/tailscale-rs/commit/9d6320fd73631d5758ce784eec62ca9fa9d794a9))
* **control:** advertise Hostinfo.RemoteConfig only from a LocalAPI that supports remote management; stop a c2n answer waiting on the HTTP/2 lock; review 71 ([c34f8d5](https://github.com/GeiserX/tailscale-rs/commit/c34f8d52809a757138c780e2a61cf2856c262546))
* **control:** cache the patches a full peer list carries, as the tracker installs them (layer of [#705](https://github.com/GeiserX/tailscale-rs/issues/705)) ([ca9caf2](https://github.com/GeiserX/tailscale-rs/commit/ca9caf2261a8e7074b617fcc8b8780a278a771e2))
* **control:** end start-up rate-limit waits on shutdown; parse HTTP dates as Go does ([f808cc9](https://github.com/GeiserX/tailscale-rs/commit/f808cc932124aaf7e8fa8820d98f79463b4e8992))
* **control:** end the aggregate's poll at an undecodable frame (layer of [#704](https://github.com/GeiserX/tailscale-rs/issues/704)) ([d8287de](https://github.com/GeiserX/tailscale-rs/commit/d8287de019695f4f0730ee2fb9a2a67b03fa59d2))
* **control:** frame every c2n refusal as Go's http.Error does (layer of [#706](https://github.com/GeiserX/tailscale-rs/issues/706)) ([8e2ee29](https://github.com/GeiserX/tailscale-rs/commit/8e2ee29b98e1506e0e56ba43d330d6c5e3fef1e3))
* **control:** keep a lite update's rate-limit wait across reconnects ([b735f5b](https://github.com/GeiserX/tailscale-rs/commit/b735f5b2e712b07ccf301a0445d531d17ab3aca6))
* **control:** keep a peer's StableTailnetID as sent, as Go does (layer of [#702](https://github.com/GeiserX/tailscale-rs/issues/702)) ([0d097fc](https://github.com/GeiserX/tailscale-rs/commit/0d097fcd2730b0729be550ad68c7d252fd68c42d))
* **control:** keep an empty PacketFilters from turning into a clear (layer of [#704](https://github.com/GeiserX/tailscale-rs/issues/704)) ([7ad8f82](https://github.com/GeiserX/tailscale-rs/commit/7ad8f8202ac97fb7c6a52ff03e178e72c115f898))
* **control:** keep peer tailnet ids out of the map trace; NULL FFI out on panic ([97fa51c](https://github.com/GeiserX/tailscale-rs/commit/97fa51cfc240db532f6b9b3301e437358a05f98b))
* **control:** keep the netmap aggregate crate-internal and end its session on a refused frame (layer of [#704](https://github.com/GeiserX/tailscale-rs/issues/704)) ([dab698a](https://github.com/GeiserX/tailscale-rs/commit/dab698af8a439901859eecd01c431b881063fa0b))
* **control:** let a reauth end the wait before a map-poll reconnect (layer of [#701](https://github.com/GeiserX/tailscale-rs/issues/701)) ([ac93cc3](https://github.com/GeiserX/tailscale-rs/commit/ac93cc3753f8b4434bbb1eea2e7c7637924c29eb))
* **control:** let a shutdown win over a rate-limit wait that ends with it (layer of [#701](https://github.com/GeiserX/tailscale-rs/issues/701)) ([aaed05f](https://github.com/GeiserX/tailscale-rs/commit/aaed05f1de13497fff667ae903024809cbbce9fd))
* **control:** netmap aggregate review fixes; decode null DERP regions and a null Domain as Go does ([5842528](https://github.com/GeiserX/tailscale-rs/commit/58425285e29503f1ec788754d73cd0cb6ee5c173))
* **control:** refresh a peer's service VIPs when a patch replaces its CapMap (layer of [#704](https://github.com/GeiserX/tailscale-rs/issues/704)) ([b343b0f](https://github.com/GeiserX/tailscale-rs/commit/b343b0f4f4aa99e0001d6b9f5c66019a979362cf))
* **control:** refuse a resumed poll after an undecodable frame (layer of [#704](https://github.com/GeiserX/tailscale-rs/issues/704)) ([cd2c2c3](https://github.com/GeiserX/tailscale-rs/commit/cd2c2c3d4488a38798b94f60d6f1de51bd0d3f2b))
* **control:** refuse to cache a self-node object the log-upload-auth strip cannot read ([f771f5b](https://github.com/GeiserX/tailscale-rs/commit/f771f5ba1f2f128aaf189179e803c27528a78821))
* **control:** remove the older netmap cache while a newer frame is installed (layer of [#705](https://github.com/GeiserX/tailscale-rs/issues/705)) ([5c23ec0](https://github.com/GeiserX/tailscale-rs/commit/5c23ec05d1c04496a3dfd8853bc8561091bfce8c))
* **control:** retry a netmap-cache removal that failed or never ran (layer of [#705](https://github.com/GeiserX/tailscale-rs/issues/705)) ([7d75a51](https://github.com/GeiserX/tailscale-rs/commit/7d75a51f38239703adbaf785f11d2938a72e3c14))
* **control:** stop rewriting the netmap cache on load (layer of [#703](https://github.com/GeiserX/tailscale-rs/issues/703)) ([46881e7](https://github.com/GeiserX/tailscale-rs/commit/46881e7c1e7836ea484a90f35f6ce181d5b3436e))
* **control:** strip log-upload-auth in the netmap cache's write path; keep decode errors from quoting it ([a1e5606](https://github.com/GeiserX/tailscale-rs/commit/a1e5606fd8d599faf26f2d55fe4e1a008719b7ce))
* **control:** strip the log-upload-auth bearer token from the self node before anything sees it (capver 151) ([134b7b9](https://github.com/GeiserX/tailscale-rs/commit/134b7b96c15815d500c453e4356421e7a42669b6))
* **runtime:** acknowledge netmap-cache installs from the peer tracker; review 66 fixes ([1c257a1](https://github.com/GeiserX/tailscale-rs/commit/1c257a1c660bb60a99179a397514f33207c7e87c))
* **runtime:** drop the netmap cache when an update is missed (layer of [#705](https://github.com/GeiserX/tailscale-rs/issues/705)) ([72c3e3a](https://github.com/GeiserX/tailscale-rs/commit/72c3e3a82683625847431c9002faa5bf58c66c41))
* **runtime:** hold netmap-cache writes after a refused frame until a poll opens a session; review 67 ([60e7ba5](https://github.com/GeiserX/tailscale-rs/commit/60e7ba56cf69641aaa170cd979971c68809372d8))
* **runtime:** netmap cache drops an older cache on eviction; keep held home-DERP changes in order; review 62 round 2 ([ae4863e](https://github.com/GeiserX/tailscale-rs/commit/ae4863e60a9d7139c2c491c21721aff05140f3d3))
* **runtime:** netmap cache follows lock-authority evictions; hold early home-DERP changes; review 62 fixes ([073b43f](https://github.com/GeiserX/tailscale-rs/commit/073b43f4723f7852adea6cec5a083adc22335d1d))
* **runtime:** netmap cache removed before a lock authority is enforced; home-DERP check as Go's; review 62 round 3 ([e33c01a](https://github.com/GeiserX/tailscale-rs/commit/e33c01a1a352a64706edfaebede2e821893ca868))
* **runtime:** persist the netmap cache from the installed aggregate, not the last full frame (capver 135/149) ([b99eda4](https://github.com/GeiserX/tailscale-rs/commit/b99eda4ee6783a66df97b0c3bced05781c48c9c3))
* **runtime:** publish a Tailnet-Lock eviction before rewriting the netmap cache (layer of [#705](https://github.com/GeiserX/tailscale-rs/issues/705)) ([97d2b4c](https://github.com/GeiserX/tailscale-rs/commit/97d2b4cf3097fcf61f2b18799276c382aa3cf354))
* **runtime:** withhold cached peers that predate the lock on a cold start (layer of [#705](https://github.com/GeiserX/tailscale-rs/issues/705)) ([e36521e](https://github.com/GeiserX/tailscale-rs/commit/e36521e36ebef4cfc4a1735bb0a48fa9bfd165b8))
* **tunnel:** drop sub-32-byte datagrams silently like wireguard-go; relay supersede test (capver 129, 141) ([1928dc2](https://github.com/GeiserX/tailscale-rs/commit/1928dc297cfcaa7089d959da165dda2f3085c8c4))

## [0.58.10](https://github.com/GeiserX/tailscale-rs/compare/v0.58.9...v0.58.10) (2026-11-24)


### Bug Fixes

* **deps:** take etherparse 0.19.1 for the RUSTSEC-2026-0596 out-of-bounds read ([#690](https://github.com/GeiserX/tailscale-rs/issues/690)) ([c173a77](https://github.com/GeiserX/tailscale-rs/commit/c173a77031384f48af2c0d455b75e6c03746731e))

## [0.58.9](https://github.com/GeiserX/tailscale-rs/compare/v0.58.8...v0.58.9) (2026-11-19)


### Bug Fixes

* **deps:** turn main's supply-chain audit green again with heapless 0.9.4 ([#686](https://github.com/GeiserX/tailscale-rs/issues/686)) ([36ba684](https://github.com/GeiserX/tailscale-rs/commit/36ba6845dbd1a38f3067be5c767ab1194f355ebd))


### Performance Improvements

* **ts_control:** decode zstd map-poll frames 3-5x faster with zrip ([#685](https://github.com/GeiserX/tailscale-rs/issues/685)) ([3f4ad59](https://github.com/GeiserX/tailscale-rs/commit/3f4ad595478186a58ede64043be00623fe75155f))

## [0.58.8](https://github.com/GeiserX/tailscale-rs/compare/v0.58.7...v0.58.8) (2026-11-06)


### Bug Fixes

* **docs:** make the site check fail on self-closed raw tags and bad config, never crash ([#679](https://github.com/GeiserX/tailscale-rs/issues/679)) ([c7fa76a](https://github.com/GeiserX/tailscale-rs/commit/c7fa76ad60905b685a28ba1e488a20c3eac3bcc2))

## [0.58.7](https://github.com/GeiserX/tailscale-rs/compare/v0.58.6...v0.58.7) (2026-11-06)


### Bug Fixes

* **docs:** check raw HTML links and #fragments in the site check ([#677](https://github.com/GeiserX/tailscale-rs/issues/677)) ([a91374d](https://github.com/GeiserX/tailscale-rs/commit/a91374dbf2f229190b795a3eb390b8f26204cee2))

## [0.58.6](https://github.com/GeiserX/tailscale-rs/compare/v0.58.5...v0.58.6) (2026-11-02)


### Bug Fixes

* **control:** keep runtime routes and hostname from reverting at control ([#671](https://github.com/GeiserX/tailscale-rs/issues/671)) ([3ef9771](https://github.com/GeiserX/tailscale-rs/commit/3ef97711c60e827cb82d12da13cede3f46fbd2f6))

## [0.58.5](https://github.com/GeiserX/tailscale-rs/compare/v0.58.4...v0.58.5) (2026-11-01)


### Bug Fixes

* **deps:** close russh and pageant SSH advisories by moving the ssh feature to russh 0.65 ([#666](https://github.com/GeiserX/tailscale-rs/issues/666)) ([3f12881](https://github.com/GeiserX/tailscale-rs/commit/3f12881984125562003bd582cffbcc7228dea27f))
* **deps:** close the crypto-bigint timing leaks in the ssh feature and make CI scan optional features ([#668](https://github.com/GeiserX/tailscale-rs/issues/668)) ([c149bae](https://github.com/GeiserX/tailscale-rs/commit/c149bae69c965da3a99b0b0b6dc64c68f412ed3b))

## [0.58.4](https://github.com/GeiserX/tailscale-rs/compare/v0.58.3...v0.58.4) (2026-10-29)


### Bug Fixes

* **control:** send the advertised endpoints on every map request ([#662](https://github.com/GeiserX/tailscale-rs/issues/662)) ([4168e0a](https://github.com/GeiserX/tailscale-rs/commit/4168e0ac4b08a9d0518e84dd225cce7bb5f03f4a))

## [0.58.3](https://github.com/GeiserX/tailscale-rs/compare/v0.58.2...v0.58.3) (2026-10-27)


### Bug Fixes

* **ci:** unblock the required hosted test on Ubuntu 26.04 and the new ctutils advisory ([#660](https://github.com/GeiserX/tailscale-rs/issues/660)) ([d741f12](https://github.com/GeiserX/tailscale-rs/commit/d741f1234571d8ded07ddf599acb427ec0c3dd3a))

## [0.58.2](https://github.com/GeiserX/tailscale-rs/compare/v0.58.1...v0.58.2) (2026-10-21)


### Bug Fixes

* **deps:** close two russh SSH server advisories by moving to 0.64.1 ([#658](https://github.com/GeiserX/tailscale-rs/issues/658)) ([4a74801](https://github.com/GeiserX/tailscale-rs/commit/4a748012366e65c2ccd0acab0e4100c6b0ffa8b9))
* **magicsock:** evict the stalest learned candidate instead of refusing a peer's new address ([#654](https://github.com/GeiserX/tailscale-rs/issues/654)) ([c3eb639](https://github.com/GeiserX/tailscale-rs/commit/c3eb639c55e7bfd3de1feb6fff754ff6b446414c))

## [0.58.1](https://github.com/GeiserX/tailscale-rs/compare/v0.58.0...v0.58.1) (2026-10-20)


### Bug Fixes

* **deps:** stop trusting certificates minted with the leaked eMudhra keys ([#655](https://github.com/GeiserX/tailscale-rs/issues/655)) ([6cc59a1](https://github.com/GeiserX/tailscale-rs/commit/6cc59a16a44c3db44b52c775dc506cdf828d0e37))

## [0.58.0](https://github.com/GeiserX/tailscale-rs/compare/v0.57.8...v0.58.0) (2026-10-18)


### Features

* **exit_node:** port-mapper flags and a one-shot --portmap-probe ([#645](https://github.com/GeiserX/tailscale-rs/issues/645)) ([b6bf137](https://github.com/GeiserX/tailscale-rs/commit/b6bf137a134312eddb2b520968c7450cba3c0fc7))
* **portmapper:** add ts_portmapper, a NAT-PMP and PCP client ([#643](https://github.com/GeiserX/tailscale-rs/issues/643)) ([dcd5ec2](https://github.com/GeiserX/tailscale-rs/commit/dcd5ec2351992c7d63f059779673b2a41e0bde54))
* **runtime:** map the underlay port with NAT-PMP or PCP, as Go does ([#644](https://github.com/GeiserX/tailscale-rs/issues/644)) ([572d377](https://github.com/GeiserX/tailscale-rs/commit/572d377610a3acce54c8ac0a652285c1dc9a5b7f))


### Bug Fixes

* **magicsock:** a failed disco pong send no longer fails the receive ([#638](https://github.com/GeiserX/tailscale-rs/issues/638)) ([6f4501e](https://github.com/GeiserX/tailscale-rs/commit/6f4501e64edaa44aab63ca69a47dc756c23b69a8))
* **magicsock:** advertise interface addresses, not the wildcard bind ([#640](https://github.com/GeiserX/tailscale-rs/issues/640)) ([f1c8373](https://github.com/GeiserX/tailscale-rs/commit/f1c8373b4dbfee08b96f32613e303f062f4cd0a6))
* **magicsock:** age reflexive addresses and keep hairpin pong sources out ([#642](https://github.com/GeiserX/tailscale-rs/issues/642)) ([00e481d](https://github.com/GeiserX/tailscale-rs/commit/00e481d1ccc1b7ece2537dc2e81a2590930fa2af))
* **magicsock:** count only sent bytes toward a connected socket, and close one that stops working ([#641](https://github.com/GeiserX/tailscale-rs/issues/641)) ([e76a9cc](https://github.com/GeiserX/tailscale-rs/commit/e76a9ccaccc21c85276c7bb7593e04424732ec59))
* **magicsock:** discover paths only for peers with traffic, as Go does ([#647](https://github.com/GeiserX/tailscale-rs/issues/647)) ([87fbbb0](https://github.com/GeiserX/tailscale-rs/commit/87fbbb06d3aeef671dfef82618a17fd53879b9be))
* **magicsock:** learn private and hairpin ping sources as Go does ([#639](https://github.com/GeiserX/tailscale-rs/issues/639)) ([96cdc2d](https://github.com/GeiserX/tailscale-rs/commit/96cdc2d31c4c74d8faf7f9d84f536e85552fe948))

## [0.57.8](https://github.com/GeiserX/tailscale-rs/compare/v0.57.7...v0.57.8) (2026-10-17)


### Bug Fixes

* **control:** report which map-poll phase stalled ([#636](https://github.com/GeiserX/tailscale-rs/issues/636)) ([988028a](https://github.com/GeiserX/tailscale-rs/commit/988028af71aff017eea94e00cf4e07f8b8f4f1ce))
* **control:** watchdog the whole map poll and report disconnections ([#634](https://github.com/GeiserX/tailscale-rs/issues/634)) ([69713c9](https://github.com/GeiserX/tailscale-rs/commit/69713c9012cb1031e221afee64dccaabf816c70e))
* **magicsock:** keep the receive pump running after a receive error ([#637](https://github.com/GeiserX/tailscale-rs/issues/637)) ([33439f2](https://github.com/GeiserX/tailscale-rs/commit/33439f2b9e41636aa857b3453968c04ca4a03883))

## [0.57.7](https://github.com/GeiserX/tailscale-rs/compare/v0.57.6...v0.57.7) (2026-10-15)


### Bug Fixes

* **forwarder:** keep exit users off the LAN on the proxy path too ([#624](https://github.com/GeiserX/tailscale-rs/issues/624)) ([6bb383a](https://github.com/GeiserX/tailscale-rs/commit/6bb383a7ba0a50e79409dc9c91723775cf07e2cf))
* **magicsock:** a rebind keeps its port, the v6 gate follows the socket, and the crate builds on Windows ([#626](https://github.com/GeiserX/tailscale-rs/issues/626)) ([f7176dc](https://github.com/GeiserX/tailscale-rs/commit/f7176dc372b474aac2daf9822056db00dc1d0ca4))
* **netstack:** run Reno congestion control as Go's gVisor does ([#627](https://github.com/GeiserX/tailscale-rs/issues/627)) ([be51756](https://github.com/GeiserX/tailscale-rs/commit/be5175645c02ea09d89197b8a98bbfd102b1b16f))
* **runtime:** a self-only netmap change now reaches IPN bus watchers, as Go's SelfChange does ([#630](https://github.com/GeiserX/tailscale-rs/issues/630)) ([be5eb65](https://github.com/GeiserX/tailscale-rs/commit/be5eb6517ac2a30d15a03377a8701208f8af6b68))
* **state:** lock the Windows state directory to the owner and Administrators as Go does ([#625](https://github.com/GeiserX/tailscale-rs/issues/625)) ([40bb717](https://github.com/GeiserX/tailscale-rs/commit/40bb7171ab9523c605bec027eedde9141fc46bf9))

## [0.57.6](https://github.com/GeiserX/tailscale-rs/compare/v0.57.5...v0.57.6) (2026-10-14)


### Bug Fixes

* **forwarder:** keep exit users off the exit host's own LAN as Go does ([#617](https://github.com/GeiserX/tailscale-rs/issues/617)) ([e93013d](https://github.com/GeiserX/tailscale-rs/commit/e93013d1bc1890a44e89d1692b35c744c4e3849f))
* **magicsock:** a parked receive loop follows the socket across a rebind ([#622](https://github.com/GeiserX/tailscale-rs/issues/622)) ([8f061b5](https://github.com/GeiserX/tailscale-rs/commit/8f061b5332638ff21962eec90e501392e9b04b63))
* **netstack:** an abandoned Accept, Connect or Receive no longer loses the connection or its data ([#619](https://github.com/GeiserX/tailscale-rs/issues/619)) ([d89bf68](https://github.com/GeiserX/tailscale-rs/commit/d89bf688fe65863a5a8f51d63cd7b6447e755b71))
* **runtime:** keep MagicDNS and cert domains across netmap deltas in TUN mode ([#618](https://github.com/GeiserX/tailscale-rs/issues/618)) ([32a14ee](https://github.com/GeiserX/tailscale-rs/commit/32a14eec1617dedbb41d1b0d2c305e557dc950e9))
* **state:** write key files atomically so a crash cannot truncate them ([#623](https://github.com/GeiserX/tailscale-rs/issues/623)) ([173cc4d](https://github.com/GeiserX/tailscale-rs/commit/173cc4ddab7228e188bb7bc98b14f9112c30835e))

## [0.57.5](https://github.com/GeiserX/tailscale-rs/compare/v0.57.4...v0.57.5) (2026-10-14)


### Bug Fixes

* **config:** write the key file owner-only ([#605](https://github.com/GeiserX/tailscale-rs/issues/605)) ([dd5ad83](https://github.com/GeiserX/tailscale-rs/commit/dd5ad83a8909191a7570786893cb1b490f28389c))
* **deps:** require ruzstd 0.9.1 so one zstd block cannot exhaust memory ([#594](https://github.com/GeiserX/tailscale-rs/issues/594)) ([f311bba](https://github.com/GeiserX/tailscale-rs/commit/f311bba16b359bd53821fc5271e5298cc3b42575))
* **forwarder:** confine host exit flows to internet destinations ([97eba1f](https://github.com/GeiserX/tailscale-rs/commit/97eba1fd9a0b54e6c0e42886c69973f5a18609e8))
* **forwarder:** confine host exit flows to internet destinations ([#603](https://github.com/GeiserX/tailscale-rs/issues/603)) ([97eba1f](https://github.com/GeiserX/tailscale-rs/commit/97eba1fd9a0b54e6c0e42886c69973f5a18609e8))
* **magicsock:** keep probing after a candidate send fails ([#606](https://github.com/GeiserX/tailscale-rs/issues/606)) ([ec5dc27](https://github.com/GeiserX/tailscale-rs/commit/ec5dc27fe33dd0872077f8e6a874e2210f0cd580))
* **magicsock:** let a fresh pong replace an untrusted best path ([#613](https://github.com/GeiserX/tailscale-rs/issues/613)) ([219f83d](https://github.com/GeiserX/tailscale-rs/commit/219f83d4fb108a1b2727ff80829c36d12eafc346))
* **magicsock:** match Go betterAddr path scoring ([219f83d](https://github.com/GeiserX/tailscale-rs/commit/219f83d4fb108a1b2727ff80829c36d12eafc346))
* **netstack:** accept connections half-closed before accept; reclaim dropped sockets ([#614](https://github.com/GeiserX/tailscale-rs/issues/614)) ([edd428f](https://github.com/GeiserX/tailscale-rs/commit/edd428fed8f3bf1424cbbeedff5c65a72efbf100))
* **netstack:** drop ingress on a full rx queue instead of growing it ([#587](https://github.com/GeiserX/tailscale-rs/issues/587)) ([719aa88](https://github.com/GeiserX/tailscale-rs/commit/719aa8891fd777daafab67700d3d05894e49b71f))
* **netstack:** guarantee FIN and Close delivery by default ([edd428f](https://github.com/GeiserX/tailscale-rs/commit/edd428fed8f3bf1424cbbeedff5c65a72efbf100))
* **netstack:** guarantee FIN and Close delivery by default ([58c89eb](https://github.com/GeiserX/tailscale-rs/commit/58c89ebf9e89ddd1e039f8abdf0670d9bff7e84c))
* **netstack:** lost FIN/Close, abandoned receives, reset listener sockets, blocking try_recv ([#599](https://github.com/GeiserX/tailscale-rs/issues/599)) ([58c89eb](https://github.com/GeiserX/tailscale-rs/commit/58c89ebf9e89ddd1e039f8abdf0670d9bff7e84c))
* **netstack:** make waking pipe try_recv non-blocking ([edd428f](https://github.com/GeiserX/tailscale-rs/commit/edd428fed8f3bf1424cbbeedff5c65a72efbf100))
* **netstack:** make waking pipe try_recv non-blocking ([58c89eb](https://github.com/GeiserX/tailscale-rs/commit/58c89ebf9e89ddd1e039f8abdf0670d9bff7e84c))
* **netstack:** preserve data after abandoned receives ([edd428f](https://github.com/GeiserX/tailscale-rs/commit/edd428fed8f3bf1424cbbeedff5c65a72efbf100))
* **netstack:** preserve data after abandoned receives ([58c89eb](https://github.com/GeiserX/tailscale-rs/commit/58c89ebf9e89ddd1e039f8abdf0670d9bff7e84c))
* **netstack:** remove reset half-open listener sockets ([edd428f](https://github.com/GeiserX/tailscale-rs/commit/edd428fed8f3bf1424cbbeedff5c65a72efbf100))
* **netstack:** remove reset half-open listener sockets ([58c89eb](https://github.com/GeiserX/tailscale-rs/commit/58c89ebf9e89ddd1e039f8abdf0670d9bff7e84c))
* **netstack:** take smoltcp 0.14.0 so fast retransmit stops backing off the RTO ([#616](https://github.com/GeiserX/tailscale-rs/issues/616)) ([da83e9b](https://github.com/GeiserX/tailscale-rs/commit/da83e9bf65d7a478f234f8d28a68bb99ae19d869))
* revoke sessions on key change, drop expired peers, ordered security updates ([#601](https://github.com/GeiserX/tailscale-rs/issues/601)) ([5076798](https://github.com/GeiserX/tailscale-rs/commit/5076798f11c61d952c72adbfdcd05d5b346a0031))
* **runtime:** order security updates and supervise forwarding consumers ([5076798](https://github.com/GeiserX/tailscale-rs/commit/5076798f11c61d952c72adbfdcd05d5b346a0031))
* **runtime:** remove expired peers from tunnel and routes ([5076798](https://github.com/GeiserX/tailscale-rs/commit/5076798f11c61d952c72adbfdcd05d5b346a0031))
* self-only netmaps, complete Hostinfo, DNS view across deltas ([#602](https://github.com/GeiserX/tailscale-rs/issues/602)) ([a3e70ac](https://github.com/GeiserX/tailscale-rs/commit/a3e70ace958d054da6b6d3f97b44ad0432b46f61))
* **serve:** store the Serve config in Go's ipn.ServeConfig wire shape ([#588](https://github.com/GeiserX/tailscale-rs/issues/588)) ([50611ab](https://github.com/GeiserX/tailscale-rs/commit/50611ab35e1b17d9bfcc6010c1ef561d036d3954))
* **tunnel:** revoke sessions after static key or PSK changes ([5076798](https://github.com/GeiserX/tailscale-rs/commit/5076798f11c61d952c72adbfdcd05d5b346a0031))


### Performance Improvements

* **exit-node:** faster exit-node data path, with unmeasured experiments opt-in ([#598](https://github.com/GeiserX/tailscale-rs/issues/598)) ([740933a](https://github.com/GeiserX/tailscale-rs/commit/740933a7197e7484d6d2e442af1502097054a612))

## [0.57.4](https://github.com/GeiserX/tailscale-rs/compare/v0.57.3...v0.57.4) (2026-10-01)


### Bug Fixes

* **deps:** move russh to 0.63.2 to close four open security advisories ([#577](https://github.com/GeiserX/tailscale-rs/issues/577)) ([fc86238](https://github.com/GeiserX/tailscale-rs/commit/fc862384f2060812e50987c68d89387769387744))

## [0.57.3](https://github.com/GeiserX/tailscale-rs/compare/v0.57.2...v0.57.3) (2026-09-29)


### Bug Fixes

* **capver:** declare #![no_std] so ts_control_serde stops linking std ([#559](https://github.com/GeiserX/tailscale-rs/issues/559)) ([e9ffb36](https://github.com/GeiserX/tailscale-rs/commit/e9ffb36be00d8374cc8144153ac8045f21e19716))
* **netstack:** stop advertising no-std for crates that link std via flume ([#560](https://github.com/GeiserX/tailscale-rs/issues/560)) ([041861c](https://github.com/GeiserX/tailscale-rs/commit/041861c341aed8ab869d2b799ae7258c0e3ff876))

## [0.57.2](https://github.com/GeiserX/tailscale-rs/compare/v0.57.1...v0.57.2) (2026-09-27)


### Bug Fixes

* **dns:** let a resolver that soft-fails over UDP answer over TCP, as Go does ([#555](https://github.com/GeiserX/tailscale-rs/issues/555)) ([6ecaa91](https://github.com/GeiserX/tailscale-rs/commit/6ecaa918201ceb56059b39a37a7b79b56322666e))

## [0.57.1](https://github.com/GeiserX/tailscale-rs/compare/v0.57.0...v0.57.1) (2026-09-23)


### Bug Fixes

* **magic_dns:** merge main into the REFUSED/SERVFAIL precedence branch ([#521](https://github.com/GeiserX/tailscale-rs/issues/521)) ([3560420](https://github.com/GeiserX/tailscale-rs/commit/3560420e0d8a3f69ca50c852577ea0123a7d495c))
* **magicsock:** land [#489](https://github.com/GeiserX/tailscale-rs/issues/489)'s call-me-maybe refusals on top of main's port ([#527](https://github.com/GeiserX/tailscale-rs/issues/527)) ([b8a2d63](https://github.com/GeiserX/tailscale-rs/commit/b8a2d630a933f0d3d74c7931f098d2b6b17734a3))

## [0.57.0](https://github.com/GeiserX/tailscale-rs/compare/v0.56.5...v0.57.0) (2026-09-23)


### Features

* **host-net:** give the CGNAT interface probe one home, not two ([#512](https://github.com/GeiserX/tailscale-rs/issues/512)) ([52a001c](https://github.com/GeiserX/tailscale-rs/commit/52a001c25bebe755385d92b153b8d69023d53077))

## [0.56.5](https://github.com/GeiserX/tailscale-rs/compare/v0.56.4...v0.56.5) (2026-09-22)


### Bug Fixes

* **magicsock:** bind an inbound CallMeMaybe to the peer that relayed it ([#503](https://github.com/GeiserX/tailscale-rs/issues/503)) ([5dcb06f](https://github.com/GeiserX/tailscale-rs/commit/5dcb06f2d293316ecc9d4b665ba5e8e82e5e8b82))

## [0.56.4](https://github.com/GeiserX/tailscale-rs/compare/v0.56.3...v0.56.4) (2026-09-22)


### Bug Fixes

* **magic_dns:** answer SERVFAIL when a refusal is mixed with other failures ([#487](https://github.com/GeiserX/tailscale-rs/issues/487)) ([5ce2305](https://github.com/GeiserX/tailscale-rs/commit/5ce2305699a1e43338f5c8537beb3e4816ffe83f))
* **packetfilter:** surface a rejected packet filter as a health warning ([#492](https://github.com/GeiserX/tailscale-rs/issues/492)) ([c10ac63](https://github.com/GeiserX/tailscale-rs/commit/c10ac63f659bdc55544d3bd17d18900e092472ee))

## [0.56.3](https://github.com/GeiserX/tailscale-rs/compare/v0.56.2...v0.56.3) (2026-09-22)


### Bug Fixes

* **magicsock:** answer a disco ping that reaches this node over DERP ([#472](https://github.com/GeiserX/tailscale-rs/issues/472)) ([8e2de14](https://github.com/GeiserX/tailscale-rs/commit/8e2de14151ef4f4c7b90f677a6c6bd1c8edf537a))
* **magicsock:** stop an unchallenged address confirming a relay path ([#474](https://github.com/GeiserX/tailscale-rs/issues/474)) ([2f7bba7](https://github.com/GeiserX/tailscale-rs/commit/2f7bba79279f8148fcae1b20b828bdb24bfaa1e0))
* **tun:** port Go's one-CGNAT route decision and keep its 10000 ceiling ([#475](https://github.com/GeiserX/tailscale-rs/issues/475)) ([225ea44](https://github.com/GeiserX/tailscale-rs/commit/225ea442d887713427b6f723b86966355d9d69df))

## [0.56.2](https://github.com/GeiserX/tailscale-rs/compare/v0.56.1...v0.56.2) (2026-09-13)


### Bug Fixes

* **magicsock:** confirm a relay path from the pong that answers it ([#458](https://github.com/GeiserX/tailscale-rs/issues/458)) ([ee341e3](https://github.com/GeiserX/tailscale-rs/commit/ee341e36f49f4258a4024cfcae71eca167f6830a))

## [0.56.1](https://github.com/GeiserX/tailscale-rs/compare/v0.56.0...v0.56.1) (2026-09-13)


### Bug Fixes

* **dns:** a mismatched TCP reply must not sink the UDP answer ([#464](https://github.com/GeiserX/tailscale-rs/issues/464)) ([25da017](https://github.com/GeiserX/tailscale-rs/commit/25da017833e3955f9a8c9084fe42c7af0702ea54))
* **dns:** race the upstream TCP hop against a slow or failed UDP hop ([#462](https://github.com/GeiserX/tailscale-rs/issues/462)) ([2179cf4](https://github.com/GeiserX/tailscale-rs/commit/2179cf4b6455639914fb643c97b9abc4372a8a2c))

## [0.56.0](https://github.com/GeiserX/tailscale-rs/compare/v0.55.2...v0.56.0) (2026-09-12)


### Features

* **control:** decode the client actions control sends for VIP services ([#459](https://github.com/GeiserX/tailscale-rs/issues/459)) ([2194f0d](https://github.com/GeiserX/tailscale-rs/commit/2194f0d55f312196ece4c25e6c58822ea5fa4756))


### Bug Fixes

* **c2n:** answer a non-GET /vip-services with 405, not the service list ([#456](https://github.com/GeiserX/tailscale-rs/issues/456)) ([8aacfe4](https://github.com/GeiserX/tailscale-rs/commit/8aacfe4505dade6ee1f81cafe3cecc87fe0aec17))

## [0.55.2](https://github.com/GeiserX/tailscale-rs/compare/v0.55.1...v0.55.2) (2026-09-11)


### Bug Fixes

* **magicsock:** re-probe a rotated peer whose new key has no path yet ([#453](https://github.com/GeiserX/tailscale-rs/issues/453)) ([4060be0](https://github.com/GeiserX/tailscale-rs/commit/4060be071e39f7a79a2400924012e231b095ea31))

## [0.55.1](https://github.com/GeiserX/tailscale-rs/compare/v0.55.0...v0.55.1) (2026-09-11)


### Bug Fixes

* **runtime:** re-probe a rotated peer now, not on the next pinger tick ([#451](https://github.com/GeiserX/tailscale-rs/issues/451)) ([588ea36](https://github.com/GeiserX/tailscale-rs/commit/588ea361e31d8e5fa965e3cdf09ea196f1e57997))

## [0.55.0](https://github.com/GeiserX/tailscale-rs/compare/v0.54.0...v0.55.0) (2026-09-11)


### Features

* **magicsock:** stop sending UDP when control sets only-tcp-443 ([#448](https://github.com/GeiserX/tailscale-rs/issues/448)) ([743aea8](https://github.com/GeiserX/tailscale-rs/commit/743aea8f358da4f3e97eb54ecdfcb2a45cdb339a))


### Bug Fixes

* **dataplane:** stop eating the app connector's transit-IP reject ([#450](https://github.com/GeiserX/tailscale-rs/issues/450)) ([c7b8522](https://github.com/GeiserX/tailscale-rs/commit/c7b852218ca6298ccde74b460a0d0512c80de41b))

## [0.54.0](https://github.com/GeiserX/tailscale-rs/compare/v0.53.1...v0.54.0) (2026-09-11)


### Features

* **magicsock:** stop pinging peers control set silent-disco for ([#445](https://github.com/GeiserX/tailscale-rs/issues/445)) ([ee7c674](https://github.com/GeiserX/tailscale-rs/commit/ee7c6740ee0ee8710df358089ba8314c885fc52a))

## [0.53.1](https://github.com/GeiserX/tailscale-rs/compare/v0.53.0...v0.53.1) (2026-09-11)


### Bug Fixes

* **stun:** stop the periodic STUN sweep when the datapath goes idle ([#443](https://github.com/GeiserX/tailscale-rs/issues/443)) ([1632f07](https://github.com/GeiserX/tailscale-rs/commit/1632f0706cf299f8a865d00a14cb93fbf372834b))

## [0.53.0](https://github.com/GeiserX/tailscale-rs/compare/v0.52.4...v0.53.0) (2026-09-11)


### Features

* **netmap:** let control switch this node off the delta netmap path ([#442](https://github.com/GeiserX/tailscale-rs/issues/442)) ([cb2b2c0](https://github.com/GeiserX/tailscale-rs/commit/cb2b2c056522a2eef9d2e32e81d69e0bdeeebf30))


### Bug Fixes

* **dns:** resolve names whose answer does not fit a UDP datagram ([#440](https://github.com/GeiserX/tailscale-rs/issues/440)) ([1e3687a](https://github.com/GeiserX/tailscale-rs/commit/1e3687adffa962407674f8e5458f34d82aa3b32a))

## [0.52.4](https://github.com/GeiserX/tailscale-rs/compare/v0.52.3...v0.52.4) (2026-09-11)


### Bug Fixes

* **packetfilter:** ignore an ACL that grants an unlocked peer access ([#436](https://github.com/GeiserX/tailscale-rs/issues/436)) ([402ba86](https://github.com/GeiserX/tailscale-rs/commit/402ba86815c4c706133cc51633e430c431392009))
* **tun:** bound the host route table by collapsing CGNAT peer routes ([#438](https://github.com/GeiserX/tailscale-rs/issues/438)) ([c133b98](https://github.com/GeiserX/tailscale-rs/commit/c133b98eaf739fbe3cc531be998e08956c145806))

## [0.52.3](https://github.com/GeiserX/tailscale-rs/compare/v0.52.2...v0.52.3) (2026-09-10)


### Bug Fixes

* **dataplane:** stop dropping the head fragment of a fragmented reply ([#430](https://github.com/GeiserX/tailscale-rs/issues/430)) ([d54996b](https://github.com/GeiserX/tailscale-rs/commit/d54996b28cf22bf5e270cf4a648613867c33399d))

## [0.52.2](https://github.com/GeiserX/tailscale-rs/compare/v0.52.1...v0.52.2) (2026-09-10)


### Bug Fixes

* **dataplane:** stop a peer's TSMP rejects driving the default log ([#428](https://github.com/GeiserX/tailscale-rs/issues/428)) ([60f61b5](https://github.com/GeiserX/tailscale-rs/commit/60f61b571ceee82570b72679e6e68f88cc2afffc))

## [0.52.1](https://github.com/GeiserX/tailscale-rs/compare/v0.52.0...v0.52.1) (2026-09-10)


### Bug Fixes

* **peerapi:** stop a dropped filter leaving the DoH gate refusing peers ([#425](https://github.com/GeiserX/tailscale-rs/issues/425)) ([302e279](https://github.com/GeiserX/tailscale-rs/commit/302e279e5d59b0c953cf4d57bd2f2faef3c58a9f))

## [0.52.0](https://github.com/GeiserX/tailscale-rs/compare/v0.51.1...v0.52.0) (2026-09-10)


### Features

* **dataplane:** say why a connection was refused, in both directions ([#421](https://github.com/GeiserX/tailscale-rs/issues/421)) ([cf0e27c](https://github.com/GeiserX/tailscale-rs/commit/cf0e27cc9b75b60d6a55259695e84e60d028a4d5))


### Bug Fixes

* **peerapi:** refuse DNS for peers the ACL gives no internet through us ([#423](https://github.com/GeiserX/tailscale-rs/issues/423)) ([fcf1279](https://github.com/GeiserX/tailscale-rs/commit/fcf1279168eaf1e401284e92d257a80f330a4544))

## [0.51.1](https://github.com/GeiserX/tailscale-rs/compare/v0.51.0...v0.51.1) (2026-09-10)


### Bug Fixes

* **dataplane:** stop dropping the replies to our own TCP and ICMP flows ([#419](https://github.com/GeiserX/tailscale-rs/issues/419)) ([3da1d5c](https://github.com/GeiserX/tailscale-rs/commit/3da1d5cfe6f36c09471dad8bd1974519828d4a19))

## [0.51.0](https://github.com/GeiserX/tailscale-rs/compare/v0.50.1...v0.51.0) (2026-09-09)


### Features

* **dns:** resolve subdomains of peers marked dns-subdomain-resolve ([#415](https://github.com/GeiserX/tailscale-rs/issues/415)) ([8c2f02a](https://github.com/GeiserX/tailscale-rs/commit/8c2f02a89d33329daf7cc4e88dc1b43ced254e50))


### Bug Fixes

* **dataplane:** stop dropping the replies to our own UDP and SCTP flows ([#418](https://github.com/GeiserX/tailscale-rs/issues/418)) ([bebe07f](https://github.com/GeiserX/tailscale-rs/commit/bebe07f8daaabf2832c5a14de885551dd553cf30))
* **exit-node:** don't fall back to a random pick for distant exit nodes ([#417](https://github.com/GeiserX/tailscale-rs/issues/417)) ([496a6b6](https://github.com/GeiserX/tailscale-rs/commit/496a6b66275ea37d268218bd338e963d313f16ba))

## [0.50.1](https://github.com/GeiserX/tailscale-rs/compare/v0.50.0...v0.50.1) (2026-09-09)


### Bug Fixes

* **peers:** don't let a departing peer evict its successor's index rows ([#412](https://github.com/GeiserX/tailscale-rs/issues/412)) ([354b405](https://github.com/GeiserX/tailscale-rs/commit/354b405225f900ef9ee4dd8812efafd26a120a3d))

## [0.50.0](https://github.com/GeiserX/tailscale-rs/compare/v0.49.1...v0.50.0) (2026-09-08)


### Features

* **runtime:** stop routing to peers whose node key control has expired ([#408](https://github.com/GeiserX/tailscale-rs/issues/408)) ([585a71b](https://github.com/GeiserX/tailscale-rs/commit/585a71bcfbbb2764809622121ba141bea126e97e))


### Bug Fixes

* **expiry:** recover an expired peer's routes, and refuse a stale send ([#410](https://github.com/GeiserX/tailscale-rs/issues/410)) ([95465c3](https://github.com/GeiserX/tailscale-rs/commit/95465c3ea155569d76b661f04db5f9b6a303a3ef))

## [0.49.1](https://github.com/GeiserX/tailscale-rs/compare/v0.49.0...v0.49.1) (2026-09-08)


### Bug Fixes

* **magic_dns:** don't let one refusing resolver end a multi-upstream forward ([#406](https://github.com/GeiserX/tailscale-rs/issues/406)) ([0df0971](https://github.com/GeiserX/tailscale-rs/commit/0df09714704f3185d58c9fa1caee8eb0867adac1))

## [0.49.0](https://github.com/GeiserX/tailscale-rs/compare/v0.48.0...v0.49.0) (2026-09-08)


### Features

* **whois:** carry UserProfile.Groups so embedders can authorise on it ([#404](https://github.com/GeiserX/tailscale-rs/issues/404)) ([68ae592](https://github.com/GeiserX/tailscale-rs/commit/68ae5927f71eec46413053c69b723937f6d7c1c1))

## [0.48.0](https://github.com/GeiserX/tailscale-rs/compare/v0.47.11...v0.48.0) (2026-09-08)


### Features

* **magicsock:** stop a refused relay server failing silently ([#400](https://github.com/GeiserX/tailscale-rs/issues/400)) ([8d01903](https://github.com/GeiserX/tailscale-rs/commit/8d019036f9ccd62aa212bbc72a9b32993e2273b5))


### Bug Fixes

* **runtime:** stop calling a peer with two same-family addresses a router ([#402](https://github.com/GeiserX/tailscale-rs/issues/402)) ([d5c0ebc](https://github.com/GeiserX/tailscale-rs/commit/d5c0ebc436181bc339c883b88c445aa8f5098b45))

## [0.47.11](https://github.com/GeiserX/tailscale-rs/compare/v0.47.10...v0.47.11) (2026-09-08)


### Bug Fixes

* **dns:** set TC on the same answers a Go node sets it on ([#395](https://github.com/GeiserX/tailscale-rs/issues/395)) ([b382be0](https://github.com/GeiserX/tailscale-rs/commit/b382be0aebeeba22ad466a00bed53ad3ebc7f014))
* **dns:** stop an oversized delegated DoH answer killing the TCP client ([#397](https://github.com/GeiserX/tailscale-rs/issues/397)) ([77daf59](https://github.com/GeiserX/tailscale-rs/commit/77daf590b5fe0cd053242bfefc7f45a1698f5242))

## [0.47.10](https://github.com/GeiserX/tailscale-rs/compare/v0.47.9...v0.47.10) (2026-09-08)


### Bug Fixes

* **dataplane:** filter SCTP on the port it carries, not on port 0 ([#393](https://github.com/GeiserX/tailscale-rs/issues/393)) ([1ab7640](https://github.com/GeiserX/tailscale-rs/commit/1ab76402dc744ff4f3eb9c0119cd361c69d5e1d6))
* **dataplane:** stop a prepended IPv6 header choosing which rule matches ([#390](https://github.com/GeiserX/tailscale-rs/issues/390)) ([a8e6985](https://github.com/GeiserX/tailscale-rs/commit/a8e69852696d3b76f8e0e15966c594f022915f63))

## [0.47.9](https://github.com/GeiserX/tailscale-rs/compare/v0.47.8...v0.47.9) (2026-09-07)


### Bug Fixes

* **runtime:** answer the TCP DNS retry a truncated answer forces ([#387](https://github.com/GeiserX/tailscale-rs/issues/387)) ([41f3a71](https://github.com/GeiserX/tailscale-rs/commit/41f3a71045738c1e56e25012b751eda85092bb47))

## [0.47.8](https://github.com/GeiserX/tailscale-rs/compare/v0.47.7...v0.47.8) (2026-09-07)


### Bug Fixes

* **control:** cache the netmap of a node that sees no peers ([#386](https://github.com/GeiserX/tailscale-rs/issues/386)) ([0798a91](https://github.com/GeiserX/tailscale-rs/commit/0798a91cc8e41c8c7c10819e4b90c3f454f94e5d))
* **control:** stop a disabled lock's chain surviving on disk, and a stale delete eating a fresh one ([#384](https://github.com/GeiserX/tailscale-rs/issues/384)) ([c39b356](https://github.com/GeiserX/tailscale-rs/commit/c39b356e7a914e77dad840837a6bed13c5e3a093))

## [0.47.7](https://github.com/GeiserX/tailscale-rs/compare/v0.47.6...v0.47.7) (2026-09-07)


### Bug Fixes

* **control:** let a locked tailnet's cold start dial its signed peers ([#382](https://github.com/GeiserX/tailscale-rs/issues/382)) ([4597946](https://github.com/GeiserX/tailscale-rs/commit/45979464fe956677e94b2f63cdd84ec83d918551))
* **magic_dns:** stop relaying a 4096-byte answer Go marks truncated ([#380](https://github.com/GeiserX/tailscale-rs/issues/380)) ([10d8ce5](https://github.com/GeiserX/tailscale-rs/commit/10d8ce5bb7490b79767d2e9bb3805f92591f5a55))

## [0.47.6](https://github.com/GeiserX/tailscale-rs/compare/v0.47.5...v0.47.6) (2026-09-06)


### Bug Fixes

* **serve:** decode the request target before the serve mux picks a mount ([#376](https://github.com/GeiserX/tailscale-rs/issues/376)) ([489eb0b](https://github.com/GeiserX/tailscale-rs/commit/489eb0b760ab5e51a8881bd6dcbec64b825fe8cb))

## [0.47.5](https://github.com/GeiserX/tailscale-rs/compare/v0.47.4...v0.47.5) (2026-09-05)


### Bug Fixes

* **magicsock:** accept disco under either of a peer's two known keys ([#372](https://github.com/GeiserX/tailscale-rs/issues/372)) ([da79897](https://github.com/GeiserX/tailscale-rs/commit/da79897bddf8f0eb06764d28b7e07abc6c8a2e72))
* **runtime:** a peer's own disco key outranks control changing its mind ([#370](https://github.com/GeiserX/tailscale-rs/issues/370)) ([a312639](https://github.com/GeiserX/tailscale-rs/commit/a31263980342b48974607fe3757f616afcdf7948))

## [0.47.4](https://github.com/GeiserX/tailscale-rs/compare/v0.47.3...v0.47.4) (2026-09-04)


### Bug Fixes

* **dns:** attach an SOA to negative MagicDNS answers so renames resolve ([#367](https://github.com/GeiserX/tailscale-rs/issues/367)) ([5dff107](https://github.com/GeiserX/tailscale-rs/commit/5dff1070693639d3d7fc83c6b58fa1db3547fc12))
* **magicsock:** a disco-key change must invalidate the direct path ([#369](https://github.com/GeiserX/tailscale-rs/issues/369)) ([8954421](https://github.com/GeiserX/tailscale-rs/commit/89544212c7446d4d832b3ef82be6b9a1babfc99a))

## [0.47.3](https://github.com/GeiserX/tailscale-rs/compare/v0.47.2...v0.47.3) (2026-09-04)


### Bug Fixes

* **control:** deny an UnsignedPeerAPIOnly peer network access via routes ([#365](https://github.com/GeiserX/tailscale-rs/issues/365)) ([fb38e79](https://github.com/GeiserX/tailscale-rs/commit/fb38e79d0f2cb845c1148baae1d7322e70144408))

## [0.47.2](https://github.com/GeiserX/tailscale-rs/compare/v0.47.1...v0.47.2) (2026-09-04)


### Bug Fixes

* **ssh:** a refused session must still report exit 254 ([#362](https://github.com/GeiserX/tailscale-rs/issues/362)) ([9ac47fa](https://github.com/GeiserX/tailscale-rs/commit/9ac47faaedce7e114c1f6522ee1cc3e139ba8646))
* **tka:** offer checkpoints in a sync offer so compacted nodes resync ([#363](https://github.com/GeiserX/tailscale-rs/issues/363)) ([03154c2](https://github.com/GeiserX/tailscale-rs/commit/03154c2016b68e0179a924a1b03ce06b7b85d8a6))

## [0.47.1](https://github.com/GeiserX/tailscale-rs/compare/v0.47.0...v0.47.1) (2026-09-04)


### Bug Fixes

* **dataplane:** refuse TSMP a host process writes into the tun ([#360](https://github.com/GeiserX/tailscale-rs/issues/360)) ([6b33e4a](https://github.com/GeiserX/tailscale-rs/commit/6b33e4a1c2b9c0fc9e377db7cfc6f4bdad4ded55))

## [0.47.0](https://github.com/GeiserX/tailscale-rs/compare/v0.46.1...v0.47.0) (2026-09-03)


### Features

* **ssh:** record sessions to a recorder instead of refusing them ([#357](https://github.com/GeiserX/tailscale-rs/issues/357)) ([3ab93f7](https://github.com/GeiserX/tailscale-rs/commit/3ab93f7695319304af3c7683d4d9be2273e2fbe4))


### Bug Fixes

* **runtime:** stop overlapping STUN sweeps rewinding the probe rotation ([#356](https://github.com/GeiserX/tailscale-rs/issues/356)) ([9f76847](https://github.com/GeiserX/tailscale-rs/commit/9f768472665dbd23783e7cc579205a25b91e66f3))

## [0.46.1](https://github.com/GeiserX/tailscale-rs/compare/v0.46.0...v0.46.1) (2026-09-03)


### Bug Fixes

* **magicsock:** rotate the STUN sweep so trailing derp servers are probed ([#354](https://github.com/GeiserX/tailscale-rs/issues/354)) ([ed91ed6](https://github.com/GeiserX/tailscale-rs/commit/ed91ed67c8ed53accac4d150d657f2f2e9f506f6))

## [0.46.0](https://github.com/GeiserX/tailscale-rs/compare/v0.45.3...v0.46.0) (2026-09-03)


### Features

* **tunnel:** answer handshake floods with cookies, not X25519 work ([#352](https://github.com/GeiserX/tailscale-rs/issues/352)) ([83a3c89](https://github.com/GeiserX/tailscale-rs/commit/83a3c892a29203b5ba63b14d852f929c7865371f)), closes [#27](https://github.com/GeiserX/tailscale-rs/issues/27)

## [0.45.3](https://github.com/GeiserX/tailscale-rs/compare/v0.45.2...v0.45.3) (2026-09-03)


### Bug Fixes

* **tka:** enforce a newly synced lock on already-admitted peers ([#349](https://github.com/GeiserX/tailscale-rs/issues/349)) ([bfdeabe](https://github.com/GeiserX/tailscale-rs/commit/bfdeabe9ed0dd0dfaf58c74da9b2273c93125b9d))

## [0.45.2](https://github.com/GeiserX/tailscale-rs/compare/v0.45.1...v0.45.2) (2026-09-03)


### Bug Fixes

* **runtime:** keep quad-100 traffic off the overlay in TUN mode ([#347](https://github.com/GeiserX/tailscale-rs/issues/347)) ([0ba3004](https://github.com/GeiserX/tailscale-rs/commit/0ba3004d52bdf65a35fe74efd97762fce89af272))

## [0.45.1](https://github.com/GeiserX/tailscale-rs/compare/v0.45.0...v0.45.1) (2026-09-02)


### Bug Fixes

* **capver:** hold the declaration at 125 — under 121 no Tailscale peer offers this node a relay path ([#335](https://github.com/GeiserX/tailscale-rs/issues/335)) ([bc09723](https://github.com/GeiserX/tailscale-rs/commit/bc0972392bb03d860a62ccf6bf6904846f081675))

## [0.45.0](https://github.com/GeiserX/tailscale-rs/compare/v0.44.0...v0.45.0) (2026-09-02)


### Features

* **control:** start from the last netmap instead of waiting for control ([#320](https://github.com/GeiserX/tailscale-rs/issues/320)) ([2387dfe](https://github.com/GeiserX/tailscale-rs/commit/2387dfe92e37fc64aacfaf9bef2c27f6ffd087b7))


### Bug Fixes

* **checks:** close a ledger code fence only on a delimiter that can actually close it ([#334](https://github.com/GeiserX/tailscale-rs/issues/334)) ([e283bd7](https://github.com/GeiserX/tailscale-rs/commit/e283bd755057a3ff6560d519a4dc9ba40d7cb165))
* **checks:** let a ledger cross-reference land only on a heading or a gap-list label ([#327](https://github.com/GeiserX/tailscale-rs/issues/327)) ([b1dd163](https://github.com/GeiserX/tailscale-rs/commit/b1dd163140551ad9b1d4fbf782f7ffef341b7942))
* **ci:** stop bin/check reporting failures the CI gate cannot see ([#336](https://github.com/GeiserX/tailscale-rs/issues/336)) ([78ae0ed](https://github.com/GeiserX/tailscale-rs/commit/78ae0ed70c34bdcbbacfa2c835955875ca1d760f))
* **control_serde:** decode the liveness ping that omits its zero-valued fields ([#319](https://github.com/GeiserX/tailscale-rs/issues/319)) ([5eb9dc9](https://github.com/GeiserX/tailscale-rs/commit/5eb9dc99b892f59512dc43b5130de827498f48d0))
* **control:** only cache a netmap somewhere private, and only replay peers we can vouch for ([#330](https://github.com/GeiserX/tailscale-rs/issues/330)) ([c506fbb](https://github.com/GeiserX/tailscale-rs/commit/c506fbb91f870acf9241c99bec18981bbd158957))
* **control:** stop calling a node with two same-family addresses a router ([#337](https://github.com/GeiserX/tailscale-rs/issues/337)) ([9141cf1](https://github.com/GeiserX/tailscale-rs/commit/9141cf1404e6b36a9ca539cdbc6e5d41104c0872))
* **dataplane:** drop IPv6 fragments hidden behind a chained extension header ([#343](https://github.com/GeiserX/tailscale-rs/issues/343)) ([5d3eaaf](https://github.com/GeiserX/tailscale-rs/commit/5d3eaaf47a5d10c227b094ab5f81c2346b898d8a))
* **dataplane:** stop IPv6 fragments bypassing the filter's RFC 1858 rules ([#342](https://github.com/GeiserX/tailscale-rs/issues/342)) ([e7e4759](https://github.com/GeiserX/tailscale-rs/commit/e7e4759680b7d87d5a0fdee084658dc38ebf252c))
* **magic_dns:** set TC on a forwarded reply that outgrows the buffer size the client asked for ([#339](https://github.com/GeiserX/tailscale-rs/issues/339)) ([7ed7224](https://github.com/GeiserX/tailscale-rs/commit/7ed722424ab77182279b2bf82c4dcca15af3b54b))
* **magicsock:** count a peer-relay pong that matched a ping we sent, even when the endpoint holds no trusted address ([#322](https://github.com/GeiserX/tailscale-rs/issues/322)) ([6bddedb](https://github.com/GeiserX/tailscale-rs/commit/6bddedb00c1642897c56c4b52e49b76349f13450))
* **magicsock:** stop a losing peer-relay pong from unlearning where the live path's data arrives ([#315](https://github.com/GeiserX/tailscale-rs/issues/315)) ([a79e6a4](https://github.com/GeiserX/tailscale-rs/commit/a79e6a46cfa97f026e4dfb965cc9ec6d4eab6329))
* **serve:** clean the request path before the serve mux picks a mount, so /api/../secret cannot reach the /api backend ([#332](https://github.com/GeiserX/tailscale-rs/issues/332)) ([3d62990](https://github.com/GeiserX/tailscale-rs/commit/3d6299071f105e2d6023448902709f09db789e48))
* **tsmp:** keep a peer's TSMP-learned disco key when the next netmap restates control's stale one ([#329](https://github.com/GeiserX/tailscale-rs/issues/329)) ([302c69e](https://github.com/GeiserX/tailscale-rs/commit/302c69ea1b41568c5b8be7a306a4104395d2f952))

## [0.44.0](https://github.com/GeiserX/tailscale-rs/compare/v0.43.3...v0.44.0) (2026-08-30)


### Features

* **c2n:** give the responder a prefix route so control can reach the LocalAPI ([#317](https://github.com/GeiserX/tailscale-rs/issues/317)) ([1579fb5](https://github.com/GeiserX/tailscale-rs/commit/1579fb50e46886080c937441f2a86506736dd397))
* **magicsock:** open peer-relay paths instead of silently falling back to DERP ([#312](https://github.com/GeiserX/tailscale-rs/issues/312)) ([a0c8276](https://github.com/GeiserX/tailscale-rs/commit/a0c82765f0d2003e3579c12b4f12787ab5d16a54))
* **status:** distinguish a subnet router from a plain peer ([#310](https://github.com/GeiserX/tailscale-rs/issues/310)) ([199fd9c](https://github.com/GeiserX/tailscale-rs/commit/199fd9c0ef299928a2d8ad355e46889bdf989259))
* **tsmp:** advertise our own disco key to a peer when its session comes up ([#314](https://github.com/GeiserX/tailscale-rs/issues/314)) ([4e6c05b](https://github.com/GeiserX/tailscale-rs/commit/4e6c05b4656653fa8a3026f5c9230152bf3a3932))
* **tsmp:** learn a peer's disco key from the TSMP advertisement it already sends us ([#308](https://github.com/GeiserX/tailscale-rs/issues/308)) ([849541f](https://github.com/GeiserX/tailscale-rs/commit/849541f54f901ad39d6afcf0e8e55019679122a6))


### Bug Fixes

* **build:** bound build parallelism outside CI too ([#316](https://github.com/GeiserX/tailscale-rs/issues/316)) ([37d6d80](https://github.com/GeiserX/tailscale-rs/commit/37d6d801e5cb9c48280ec394fea92bc51bb1c859))
* **capver:** declare 125, the highest capability version this node implements ([#311](https://github.com/GeiserX/tailscale-rs/issues/311)) ([6ef1bdb](https://github.com/GeiserX/tailscale-rs/commit/6ef1bdbd16b88aec12e82551e8cb78350700c894))
* **magicsock:** don't let a peer's relay server aim our sends or grow our state ([#313](https://github.com/GeiserX/tailscale-rs/issues/313)) ([c269192](https://github.com/GeiserX/tailscale-rs/commit/c26919225037cbdd3c77b872e12564882b8f7c4c))
* **serve:** stop a /api mount from swallowing /apifoo ([#307](https://github.com/GeiserX/tailscale-rs/issues/307)) ([e41d208](https://github.com/GeiserX/tailscale-rs/commit/e41d208365145d6ce53f7275758cff1fe76805c7))
* **tsmp:** send the disco-key advertisement ahead of the traffic a fresh session flushes ([#318](https://github.com/GeiserX/tailscale-rs/issues/318)) ([6ae2d0b](https://github.com/GeiserX/tailscale-rs/commit/6ae2d0b9c395022f5fb431a2df3fed709d970228))

## [0.43.3](https://github.com/GeiserX/tailscale-rs/compare/v0.43.2...v0.43.3) (2026-08-25)


### Bug Fixes

* **netstack:** guard the last two recycled-slot sites [#298](https://github.com/GeiserX/tailscale-rs/issues/298) missed ([#302](https://github.com/GeiserX/tailscale-rs/issues/302)) ([4c8b456](https://github.com/GeiserX/tailscale-rs/commit/4c8b456d32af0560351165fe1d89ace7719a46cb))
* **netstack:** reject handles for recycled socket types ([#298](https://github.com/GeiserX/tailscale-rs/issues/298)) ([66f33ec](https://github.com/GeiserX/tailscale-rs/commit/66f33ec4f4d204507c9a09427cdfc93fe109075f))

## [0.43.2](https://github.com/GeiserX/tailscale-rs/compare/v0.43.1...v0.43.2) (2026-08-25)


### Bug Fixes

* **deps:** patch h2 unbounded empty DATA frames (RUSTSEC-2026-0258) ([#299](https://github.com/GeiserX/tailscale-rs/issues/299)) ([f93e7e8](https://github.com/GeiserX/tailscale-rs/commit/f93e7e8ec503312f0d0b94ec1103697ba88bba8b))

## [0.43.1](https://github.com/GeiserX/tailscale-rs/compare/v0.43.0...v0.43.1) (2026-08-12)


### Bug Fixes

* **deps:** bump russh 0.61.2 -&gt; 0.62.6 (4 security advisories) ([#292](https://github.com/GeiserX/tailscale-rs/issues/292)) ([9d847a6](https://github.com/GeiserX/tailscale-rs/commit/9d847a6e252c0b268f823145ccfa4fc04006798d))

## [0.43.0](https://github.com/GeiserX/tailscale-rs/compare/v0.42.1...v0.43.0) (2026-07-12)


### Features

* **bindings:** expose tsnet Server dual-cred Loopback + LocalClient in C/Python/Elixir ([281f21d](https://github.com/GeiserX/tailscale-rs/commit/281f21dc6c9b3669bf3751e04b2bb14e42c45f44))
* **tsnet:** implement Server::listen/listen_packet with a tcp/udp network parser ([470e49f](https://github.com/GeiserX/tailscale-rs/commit/470e49fd3a38516870a27ae914adf70d0556738a))
* **tsnet:** Server::dial tcp/udp network-string parsing over Device::dial{,_tcp,_udp} ([7850012](https://github.com/GeiserX/tailscale-rs/commit/78500123993bb2d316d4671b6c98439f8bc9a4aa))
* **tsnet:** Server::listen_funnel/listen_service wrappers, split lifecycle-start from typed error ([e85875f](https://github.com/GeiserX/tailscale-rs/commit/e85875f279e315805761d9254d87dec4cc5c23ed))
* **tsnet:** Server::loopback full Go parity — LocalAPI cred + in-process HTTP server, + local_client/http_client ([ddf19f3](https://github.com/GeiserX/tailscale-rs/commit/ddf19f3092528a6f87ca9c9ab8045367899aa8c9))
* **tsnet:** tsnet_echo example + facade docs & Go API mapping ([22741be](https://github.com/GeiserX/tailscale-rs/commit/22741be86fa9fde938514d6b75f2c2e6309e7599))


### Bug Fixes

* **metrics:** use portable-atomic for AtomicU64 (32-bit target support) ([#280](https://github.com/GeiserX/tailscale-rs/issues/280)) ([6c7a1bd](https://github.com/GeiserX/tailscale-rs/commit/6c7a1bd9104e7fb444105bc721a5b8e0cc9443b1))
* **tsnet:** address 5 review findings on the tsnet facade ([8a81ba9](https://github.com/GeiserX/tailscale-rs/commit/8a81ba9b09f6b23c8ca9c959278dea243e5d10cf))
* **tsnet:** address 7 CodeRabbit review findings on PR [#283](https://github.com/GeiserX/tailscale-rs/issues/283) ([b871761](https://github.com/GeiserX/tailscale-rs/commit/b871761b9e4c506182dafb2367315015d76e1cd2))

## [0.42.1](https://github.com/GeiserX/tailscale-rs/compare/v0.42.0...v0.42.1) (2026-07-11)


### Bug Fixes

* **control:** stable interactive login via Followup long-poll ([#278](https://github.com/GeiserX/tailscale-rs/issues/278)) ([5340d8d](https://github.com/GeiserX/tailscale-rs/commit/5340d8d72d4547a9a772016619815181c61d3ca6))

## [0.42.0](https://github.com/GeiserX/tailscale-rs/compare/v0.41.0...v0.42.0) (2026-06-15)


### Features

* add Device::tka_log for the tailnet-lock AUM history ([#269](https://github.com/GeiserX/tailscale-rs/issues/269)) ([0bc6f2f](https://github.com/GeiserX/tailscale-rs/commit/0bc6f2f1d5f27814d559f92d1664f897c8ab4df9))

## [0.41.0](https://github.com/GeiserX/tailscale-rs/compare/v0.40.0...v0.41.0) (2026-06-15)


### Features

* add Device::suggest_exit_node mirroring Go SuggestExitNode ([#267](https://github.com/GeiserX/tailscale-rs/issues/267)) ([73f56b1](https://github.com/GeiserX/tailscale-rs/commit/73f56b1ef06f2ae3587f731609fd25a0db5a9884))
* add up/set pref Config fields — app-connector advertise, auto-update, operator, nickname, posture, webclient ([#268](https://github.com/GeiserX/tailscale-rs/issues/268)) ([8e207af](https://github.com/GeiserX/tailscale-rs/commit/8e207afab4c870c9ecf1d6178abdd85e2ad81539))


### Bug Fixes

* publish ts_netmon crate so the workspace release completes ([#264](https://github.com/GeiserX/tailscale-rs/issues/264)) ([2871446](https://github.com/GeiserX/tailscale-rs/commit/2871446b62745ce98b4c120c1f3d3b5bffa8a877))

## [0.40.0](https://github.com/GeiserX/tailscale-rs/compare/v0.39.0...v0.40.0) (2026-06-15)


### Features

* add engine surface for daemon — listen port, peer SSH host keys, re_stun ([#263](https://github.com/GeiserX/tailscale-rs/issues/263)) ([66f8626](https://github.com/GeiserX/tailscale-rs/commit/66f86268a9d578ed6a66fc8765405c6d48b461fb))
* auto re-auth on node-key expiry instead of going permanently offline ([#260](https://github.com/GeiserX/tailscale-rs/issues/260)) ([fea03ab](https://github.com/GeiserX/tailscale-rs/commit/fea03ab0f6ef38a796ed5b7577bd398638c85606))
* **control:** advertise and decode zstd-compressed map responses ([#257](https://github.com/GeiserX/tailscale-rs/issues/257)) ([cc51772](https://github.com/GeiserX/tailscale-rs/commit/cc517725d29daf8ce36b1ec62068ff2251c7e55e))
* **hostinfo:** detect Container + Env to match Go hostinfo.New ([#255](https://github.com/GeiserX/tailscale-rs/issues/255)) ([26d5abc](https://github.com/GeiserX/tailscale-rs/commit/26d5abc3959a412b571d8185bb0b477eb5890487))
* opt-in network monitor with auto-rebind on link change (slice a: core + supervisor) ([#261](https://github.com/GeiserX/tailscale-rs/issues/261)) ([14d885a](https://github.com/GeiserX/tailscale-rs/commit/14d885acc771aac331f2042f138ca6ad2a5f48fb))


### Bug Fixes

* poll for admin approval instead of dying when no auth URL ([#262](https://github.com/GeiserX/tailscale-rs/issues/262)) ([c3e27c7](https://github.com/GeiserX/tailscale-rs/commit/c3e27c7c06b7fc069a58746987d053ddec810468))

## [0.39.0](https://github.com/GeiserX/tailscale-rs/compare/v0.38.0...v0.39.0) (2026-06-15)


### Features

* **derp:** honor the server's advertised send rate-limit ([#249](https://github.com/GeiserX/tailscale-rs/issues/249)) ([c04e70c](https://github.com/GeiserX/tailscale-rs/commit/c04e70cfb1fa5ce9c0fd35b3b34606d3e199db4c))
* **magicsock:** ping immediately on CallMeMaybe, bypassing the discovery floor ([#246](https://github.com/GeiserX/tailscale-rs/issues/246)) ([cd4beb4](https://github.com/GeiserX/tailscale-rs/commit/cd4beb47d2c2604201c47ab1e4a289a22838cd35))
* **runtime:** stop the periodic STUN sweep while there are no peers ([#247](https://github.com/GeiserX/tailscale-rs/issues/247)) ([e2eaf0f](https://github.com/GeiserX/tailscale-rs/commit/e2eaf0f4bfcaf24f394379bd6450e9f1d3f25107))


### Bug Fixes

* **control-serde:** serialize ProtoPortRange as Go's TextMarshaler string ([#245](https://github.com/GeiserX/tailscale-rs/issues/245)) ([753de69](https://github.com/GeiserX/tailscale-rs/commit/753de697c4f713f92787a4747a5242fb29345176))
* **control:** full Hostinfo on side-command requests + fix stale STUN test ([#244](https://github.com/GeiserX/tailscale-rs/issues/244)) ([1b8917e](https://github.com/GeiserX/tailscale-rs/commit/1b8917e2da8bd0fae4d655ec2b015b4ab456ba43))
* **dataplane:** handle IPv4 fragments like Go decode4 + filter pre() ([#253](https://github.com/GeiserX/tailscale-rs/issues/253)) ([a2fd8fa](https://github.com/GeiserX/tailscale-rs/commit/a2fd8fa4048f802964f4af3975c8428848a9c4d6))
* **dns:** echo RD + set RA and only compress multi-answer names, matching Go ([#242](https://github.com/GeiserX/tailscale-rs/issues/242)) ([59bc54c](https://github.com/GeiserX/tailscale-rs/commit/59bc54cc89d81e6a52a09df07fcf1a5405da0930))
* **magic-dns:** SERVFAIL not NXDOMAIN when an off-tailnet name can't be forwarded ([#248](https://github.com/GeiserX/tailscale-rs/issues/248)) ([a8efb90](https://github.com/GeiserX/tailscale-rs/commit/a8efb90ad513a18b1816d0fdd4b1ded9672f08ac))
* **magicsock:** send SOFTWARE+FINGERPRINT on STUN binding request to match Go ([#241](https://github.com/GeiserX/tailscale-rs/issues/241)) ([d970570](https://github.com/GeiserX/tailscale-rs/commit/d9705704cb39261854a4e79b02ffeadf1ddcf9dd))

## [0.38.0](https://github.com/GeiserX/tailscale-rs/compare/v0.37.4...v0.38.0) (2026-06-15)


### Features

* advertise a genuine-looking Hostinfo to control ([#234](https://github.com/GeiserX/tailscale-rs/issues/234)) ([fd66c5d](https://github.com/GeiserX/tailscale-rs/commit/fd66c5d1a2f75df6d4c604ebaa169a173aa2fb14))
* **control:** carry NetInfo whole across every map request (working_udp + mapping_varies) ([#240](https://github.com/GeiserX/tailscale-rs/issues/240)) ([4759ccb](https://github.com/GeiserX/tailscale-rs/commit/4759ccbbc80ab61f4a1abad564568fd87402163b))
* **magicsock:** match Go disco ping cadence to quiet steady-state probing ([#236](https://github.com/GeiserX/tailscale-rs/issues/236)) ([0e2cecd](https://github.com/GeiserX/tailscale-rs/commit/0e2cecd03c0769c9410b7bf30146ffa07b15dbd9))


### Bug Fixes

* accept a reason-less PeerGone and tolerate unknown reason bytes ([#230](https://github.com/GeiserX/tailscale-rs/issues/230)) ([d2dc7b1](https://github.com/GeiserX/tailscale-rs/commit/d2dc7b1f4851dd592db3c578f005c94c1f2c1254))
* answer NOTIMP for NS/SOA/HINFO/AXFR on tailnet names ([#229](https://github.com/GeiserX/tailscale-rs/issues/229)) ([e789c79](https://github.com/GeiserX/tailscale-rs/commit/e789c7936418161c6aca1276be161e7e2061f9a5))
* **control-serde:** send all Hostinfo/NetInfo wire keys under Go's exact casing ([#239](https://github.com/GeiserX/tailscale-rs/issues/239)) ([da10905](https://github.com/GeiserX/tailscale-rs/commit/da1090540c942371e11976cee9f28068eb315b80))
* **control:** macOS product OSVersion + Linux Distro hostinfo + IPNVersion/OS wire-key fix ([#238](https://github.com/GeiserX/tailscale-rs/issues/238)) ([daeafdf](https://github.com/GeiserX/tailscale-rs/commit/daeafdf7df277ba52ac79cb0e117e82e74af6209))
* decode SSHRecorderFailureAction wire keys as PascalCase ([#231](https://github.com/GeiserX/tailscale-rs/issues/231)) ([a900522](https://github.com/GeiserX/tailscale-rs/commit/a900522091f26b0a564db96fffe664b99488933b))
* hold an idle non-home DERP connection for 60s to match wireguard-go ([#233](https://github.com/GeiserX/tailscale-rs/issues/233)) ([fb80a12](https://github.com/GeiserX/tailscale-rs/commit/fb80a12406a42e2302cffd259a7c23e3e49f2c16))
* honor HTTP 429 Retry-After on register instead of a local retry schedule ([#227](https://github.com/GeiserX/tailscale-rs/issues/227)) ([f01c44d](https://github.com/GeiserX/tailscale-rs/commit/f01c44d345e50a19b7ad7d6fa454445762d58658))
* **magicsock:** jitter periodic STUN re-probe to match Go cadence ([#237](https://github.com/GeiserX/tailscale-rs/issues/237)) ([fd6d174](https://github.com/GeiserX/tailscale-rs/commit/fd6d174bd9260d96aad24e5ecda4fd9e722063cd))
* make the control runner the single DERP home-region authority ([#235](https://github.com/GeiserX/tailscale-rs/issues/235)) ([a4803ea](https://github.com/GeiserX/tailscale-rs/commit/a4803eac8a1f03bb6b9527eb9bca57a5036b4394))
* refuse final-component symlinks atomically on taildrop opens ([#224](https://github.com/GeiserX/tailscale-rs/issues/224)) ([df00b72](https://github.com/GeiserX/tailscale-rs/commit/df00b7237cc8ab4f495066b8c73921e871d47e33))
* reset map-poll backoff on a substantive netmap, not on keep-alives ([#226](https://github.com/GeiserX/tailscale-rs/issues/226)) ([57f381f](https://github.com/GeiserX/tailscale-rs/commit/57f381f05624673a38b63a95e71beba2b5ba9ff8))
* set the netstack MTU to the overlay MTU so MSS fits the tunnel ([#232](https://github.com/GeiserX/tailscale-rs/issues/232)) ([f3fa8d9](https://github.com/GeiserX/tailscale-rs/commit/f3fa8d91ffac3d01ff472fddc51db85a064b0c31))
* validate peerAPI requests against Host/Origin/Referer before dispatch ([#228](https://github.com/GeiserX/tailscale-rs/issues/228)) ([9d58d4f](https://github.com/GeiserX/tailscale-rs/commit/9d58d4f446906d05390252ec2ac006241a4c763b))

## [0.37.4](https://github.com/GeiserX/tailscale-rs/compare/v0.37.3...v0.37.4) (2026-06-14)


### Bug Fixes

* **tunnel:** re-initiate the handshake when a send hears nothing back (~15s) ([#222](https://github.com/GeiserX/tailscale-rs/issues/222)) ([a9f1936](https://github.com/GeiserX/tailscale-rs/commit/a9f19364ab5e239e5fc9fb2104c400b04bb2fea5))

## [0.37.3](https://github.com/GeiserX/tailscale-rs/compare/v0.37.2...v0.37.3) (2026-06-14)


### Bug Fixes

* **control:** do not treat an empty Peers array as a full peer reset ([#218](https://github.com/GeiserX/tailscale-rs/issues/218)) ([af61d80](https://github.com/GeiserX/tailscale-rs/commit/af61d80e6b1d2adbceeac35df122ea3bc6ebb6c7))

## [0.37.2](https://github.com/GeiserX/tailscale-rs/compare/v0.37.1...v0.37.2) (2026-06-14)


### Bug Fixes

* **netcheck:** smooth the home-region best candidate over a 5-min window ([#216](https://github.com/GeiserX/tailscale-rs/issues/216)) ([a433067](https://github.com/GeiserX/tailscale-rs/commit/a433067f848a532cbc4732196509f941e19c2e28))

## [0.37.1](https://github.com/GeiserX/tailscale-rs/compare/v0.37.0...v0.37.1) (2026-06-14)


### Bug Fixes

* **dns:** scope the macOS host resolver to suffixes, never install a global one ([#214](https://github.com/GeiserX/tailscale-rs/issues/214)) ([b6d30a2](https://github.com/GeiserX/tailscale-rs/commit/b6d30a2a728a60ad5c80bfcc70b0b3f8755d749f))

## [0.37.0](https://github.com/GeiserX/tailscale-rs/compare/v0.36.0...v0.37.0) (2026-06-14)


### Features

* **taildrop:** reap abandoned partial files after a delay ([#213](https://github.com/GeiserX/tailscale-rs/issues/213)) ([ade7186](https://github.com/GeiserX/tailscale-rs/commit/ade71864d61aab922203b27f516ec8fc7d9a8d6e))


### Bug Fixes

* **control-noise:** refuse an exhausted nonce with a typed error, not a panic ([#211](https://github.com/GeiserX/tailscale-rs/issues/211)) ([d0e228c](https://github.com/GeiserX/tailscale-rs/commit/d0e228cffc74f937a0535c1de5d846c1f7c455fd))

## [0.36.0](https://github.com/GeiserX/tailscale-rs/compare/v0.35.8...v0.36.0) (2026-06-14)


### Features

* **runtime:** warn when self is locked out of the active network lock ([#210](https://github.com/GeiserX/tailscale-rs/issues/210)) ([df5c685](https://github.com/GeiserX/tailscale-rs/commit/df5c685f7e6d7652d0389fd20c3f1fe922ab1d62))


### Bug Fixes

* **derp:** document the intentional 64KiB inbound frame cap, drop dead const ([#208](https://github.com/GeiserX/tailscale-rs/issues/208)) ([7cbdb6e](https://github.com/GeiserX/tailscale-rs/commit/7cbdb6e1717863f5023e2cc032a28466cfe9dac3))

## [0.35.8](https://github.com/GeiserX/tailscale-rs/compare/v0.35.7...v0.35.8) (2026-06-14)


### Bug Fixes

* **taildrop:** serialize same-name transfers and refuse symlinked store paths ([#206](https://github.com/GeiserX/tailscale-rs/issues/206)) ([4064854](https://github.com/GeiserX/tailscale-rs/commit/4064854dad644720b4d66e1202154d0b2031836d))

## [0.35.7](https://github.com/GeiserX/tailscale-rs/compare/v0.35.6...v0.35.7) (2026-06-14)


### Bug Fixes

* **disco:** parse a pre-1.16 node-key-less Ping, drop it fail-closed ([#204](https://github.com/GeiserX/tailscale-rs/issues/204)) ([615757f](https://github.com/GeiserX/tailscale-rs/commit/615757f1abe4823cd7c4cdec757b770053b18d7a))

## [0.35.6](https://github.com/GeiserX/tailscale-rs/compare/v0.35.5...v0.35.6) (2026-06-14)


### Bug Fixes

* **dataplane:** always accept inbound TSMP, bypassing the ACL ([#200](https://github.com/GeiserX/tailscale-rs/issues/200)) ([353e56e](https://github.com/GeiserX/tailscale-rs/commit/353e56ecc9cfe444d2a8f7c98193322b810f961f))
* **derp:** send ClientInfo with Go's exact JSON wire keys ([#203](https://github.com/GeiserX/tailscale-rs/issues/203)) ([14244a5](https://github.com/GeiserX/tailscale-rs/commit/14244a544eda8646159ee4ee466a664642f2f906))
* **magicsock:** accept the alternate 0x8020 XOR-MAPPED-ADDRESS in STUN responses ([#202](https://github.com/GeiserX/tailscale-rs/issues/202)) ([d8df398](https://github.com/GeiserX/tailscale-rs/commit/d8df398809ab81ffe0cafa80fa4efff76c979834))

## [0.35.5](https://github.com/GeiserX/tailscale-rs/compare/v0.35.4...v0.35.5) (2026-06-14)


### Bug Fixes

* **dataplane:** drop multicast and link-local destinations before the ACL ([#198](https://github.com/GeiserX/tailscale-rs/issues/198)) ([6e257c8](https://github.com/GeiserX/tailscale-rs/commit/6e257c870eb0d3ab6dde14b81ae924ddcc0be451))

## [0.35.4](https://github.com/GeiserX/tailscale-rs/compare/v0.35.3...v0.35.4) (2026-06-13)


### Bug Fixes

* **netcheck:** apply preferred-DERP selection hysteresis to stop home-relay flapping ([#196](https://github.com/GeiserX/tailscale-rs/issues/196)) ([8cc6b4f](https://github.com/GeiserX/tailscale-rs/commit/8cc6b4f51d217bbed4412a3dbef8f2ccacf5553b))

## [0.35.3](https://github.com/GeiserX/tailscale-rs/compare/v0.35.2...v0.35.3) (2026-06-13)


### Bug Fixes

* **derp:** skip unknown frame types instead of tearing down the connection ([#194](https://github.com/GeiserX/tailscale-rs/issues/194)) ([22e4cc0](https://github.com/GeiserX/tailscale-rs/commit/22e4cc0eb3c333cb4f113a531aec71ccf96c6d45))

## [0.35.2](https://github.com/GeiserX/tailscale-rs/compare/v0.35.1...v0.35.2) (2026-06-13)


### Bug Fixes

* **tunnel:** do not arm the reactive keepalive on a received keepalive ([#190](https://github.com/GeiserX/tailscale-rs/issues/190)) ([6dbe36b](https://github.com/GeiserX/tailscale-rs/commit/6dbe36bf8cec715916db45c6933eadba8edd667c))

## [0.35.1](https://github.com/GeiserX/tailscale-rs/compare/v0.35.0...v0.35.1) (2026-06-13)


### Bug Fixes

* **runtime:** give the control runner an unbounded mailbox ([#188](https://github.com/GeiserX/tailscale-rs/issues/188)) ([c16da70](https://github.com/GeiserX/tailscale-rs/commit/c16da701131b677acd2a52db0c0b1bf7b8209a98))

## [0.35.0](https://github.com/GeiserX/tailscale-rs/compare/v0.34.2...v0.35.0) (2026-06-13)


### Features

* **tka:** cross-peer rotation-obsolete peer dropping ([#186](https://github.com/GeiserX/tailscale-rs/issues/186)) ([c145ddf](https://github.com/GeiserX/tailscale-rs/commit/c145ddf55c00c045c6a4119a0dce197f4554e784))
* **tka:** RotationDetails extraction for rotation-obsolete peer dropping ([#184](https://github.com/GeiserX/tailscale-rs/issues/184)) ([7c7f4ed](https://github.com/GeiserX/tailscale-rs/commit/7c7f4ed3a43f431744080ddcfd4b36ae81461574))

## [0.34.2](https://github.com/GeiserX/tailscale-rs/compare/v0.34.1...v0.34.2) (2026-06-13)


### Bug Fixes

* **taildrop:** verify full length before finalize; bound and truncate resume ([#182](https://github.com/GeiserX/tailscale-rs/issues/182)) ([440bb57](https://github.com/GeiserX/tailscale-rs/commit/440bb57f9d8c820aea20e2592055487f67b244df))

## [0.34.1](https://github.com/GeiserX/tailscale-rs/compare/v0.34.0...v0.34.1) (2026-06-13)


### Bug Fixes

* re-trigger release for the control-plane liveness and Cap parity fixes ([#180](https://github.com/GeiserX/tailscale-rs/issues/180)) ([18da4b8](https://github.com/GeiserX/tailscale-rs/commit/18da4b8f1dc9d99a36cfea06738352d9c7e36870))

## [0.34.0](https://github.com/GeiserX/tailscale-rs/compare/v0.33.0...v0.34.0) (2026-06-13)


### Features

* **tka:** enforce Tailnet Lock at the peer-trust chokepoint ([#176](https://github.com/GeiserX/tailscale-rs/issues/176)) ([2e581ac](https://github.com/GeiserX/tailscale-rs/commit/2e581ace187a27cde2f2d230d86a3b231d94499f))

## [0.33.0](https://github.com/GeiserX/tailscale-rs/compare/v0.32.0...v0.33.0) (2026-06-13)


### Features

* **tka:** genesis-checkpoint builder + Argon2i disablement_value (tsr-cfw) ([#173](https://github.com/GeiserX/tailscale-rs/issues/173)) ([e27a85c](https://github.com/GeiserX/tailscale-rs/commit/e27a85cad6e5d4e50c1577caa67b286911e20b9a))
* **tsnet:** Device::tka_init — initialize Tailnet Lock (tsr-cfw, epic complete) ([#175](https://github.com/GeiserX/tailscale-rs/issues/175)) ([6c31d8b](https://github.com/GeiserX/tailscale-rs/commit/6c31d8b48e564a05b1a981bb3551973a90157e6d))

## [0.32.0](https://github.com/GeiserX/tailscale-rs/compare/v0.31.0...v0.32.0) (2026-06-13)


### Features

* **control:** TKA mutation RPC client methods (tsr-cfw) ([#168](https://github.com/GeiserX/tailscale-rs/issues/168)) ([79bb19a](https://github.com/GeiserX/tailscale-rs/commit/79bb19a880f41fb44ad5fd35d00f8b8a63d571f2))
* **tka:** NodeKeySignature::sign_direct + TKA mutation RPC wire types (tsr-cfw) ([#167](https://github.com/GeiserX/tailscale-rs/issues/167)) ([29fcc27](https://github.com/GeiserX/tailscale-rs/commit/29fcc27a7ec1a7b341586d65d137694fb2b02cae))
* **tsnet:** add Device::http_connector for HTTP over the tailnet (tsr-6fw) ([#165](https://github.com/GeiserX/tailscale-rs/issues/165)) ([91b6184](https://github.com/GeiserX/tailscale-rs/commit/91b618413c19ec898f4587d3255f57f509f87869))
* **tsnet:** Device::tka_disable — submit the disablement secret (tsr-cfw) ([#170](https://github.com/GeiserX/tailscale-rs/issues/170)) ([40cc81d](https://github.com/GeiserX/tailscale-rs/commit/40cc81d4084b3c3036e5b2b31cbd985c1ed5e74a))
* **tsnet:** Device::tka_sign + NodeKeySignature::serialize (tsr-cfw) ([#169](https://github.com/GeiserX/tailscale-rs/issues/169)) ([d3e99cd](https://github.com/GeiserX/tailscale-rs/commit/d3e99cd1d8ee263c8735c7878351da688a22dbac))


### Bug Fixes

* **deps:** bump pyo3 0.28 -&gt; 0.29 to clear RUSTSEC-2026-0176/0177 (tsr-s0y) ([#171](https://github.com/GeiserX/tailscale-rs/issues/171)) ([8c10302](https://github.com/GeiserX/tailscale-rs/commit/8c103022202afdc6f94b45edb13bab0c3980b581))

## [0.31.0](https://github.com/GeiserX/tailscale-rs/compare/v0.30.1...v0.31.0) (2026-06-13)


### ⚠ BREAKING CHANGES

* **ts_tunnel:** zeroize WireGuard symmetric key material on drop (tsr-9nu) ([#164](https://github.com/GeiserX/tailscale-rs/issues/164))

### Features

* **tka:** add Aum::sign + pin the sign-&gt;verify round-trip KAT (tsr-cfw) ([#163](https://github.com/GeiserX/tailscale-rs/issues/163)) ([5ea65e1](https://github.com/GeiserX/tailscale-rs/commit/5ea65e194a694c308237f75a651be33e1bdaaf39))
* **ts_tunnel:** zeroize WireGuard symmetric key material on drop (tsr-9nu) ([#164](https://github.com/GeiserX/tailscale-rs/issues/164)) ([93f804d](https://github.com/GeiserX/tailscale-rs/commit/93f804d13735a17e2972e78380ac4779fecb727d))


### Bug Fixes

* **docs:** repair broken intra-doc links across the workspace; add exit-DNS antileak test ([#158](https://github.com/GeiserX/tailscale-rs/issues/158)) ([f43c51a](https://github.com/GeiserX/tailscale-rs/commit/f43c51ab8253fa4b95fdad0df78c52a63c5a9aef))
* **magicsock:** confirm the pinged path on any pong source (match Go; tsr-ugm) ([#160](https://github.com/GeiserX/tailscale-rs/issues/160)) ([3adbe4c](https://github.com/GeiserX/tailscale-rs/commit/3adbe4c2826e39483c2cc6a03b91171b297368d4))

## [0.30.1](https://github.com/GeiserX/tailscale-rs/compare/v0.30.0...v0.30.1) (2026-06-13)


### Bug Fixes

* **ffi:** null-check the parse entry points, fix IPv6 scope_id + recursion landmine ([#155](https://github.com/GeiserX/tailscale-rs/issues/155)) ([193e522](https://github.com/GeiserX/tailscale-rs/commit/193e5227cce97de8894802a0e28e1db71b546e26))
* **ffi:** null-safe slice conversion in tcp/udp send/recv ([#157](https://github.com/GeiserX/tailscale-rs/issues/157)) ([5545c2a](https://github.com/GeiserX/tailscale-rs/commit/5545c2a81e1f15b54caf57618b626b5991fd77e7))

## [0.30.0](https://github.com/GeiserX/tailscale-rs/compare/v0.29.3...v0.30.0) (2026-06-13)


### Features

* **runtime:** add Device::query_dns through the live MagicDNS forwarder ([#152](https://github.com/GeiserX/tailscale-rs/issues/152)) ([d737e08](https://github.com/GeiserX/tailscale-rs/commit/d737e08301d9af8a2964544cb9608b886c2f2daf))


### Bug Fixes

* **control:** bound control-plane response body reads against OOM ([#149](https://github.com/GeiserX/tailscale-rs/issues/149)) ([a4eed0d](https://github.com/GeiserX/tailscale-rs/commit/a4eed0d95cb9579d112e4cb69b6e9b61fb873a0a))
* **magicdns:** bound concurrent in-flight forwarded queries ([#148](https://github.com/GeiserX/tailscale-rs/issues/148)) ([190b08f](https://github.com/GeiserX/tailscale-rs/commit/190b08f0e3080e650b4cc83c52044f7a6167db2f))
* **tun:** read into an MTU-sized buffer so inbound packets aren't dropped ([#151](https://github.com/GeiserX/tailscale-rs/issues/151)) ([ef14d15](https://github.com/GeiserX/tailscale-rs/commit/ef14d153fc4c9d440c9a8a04a72d2720d4de24c4))

## [0.29.3](https://github.com/GeiserX/tailscale-rs/compare/v0.29.2...v0.29.3) (2026-06-12)


### Bug Fixes

* **bart:** correct lookup_prefix_lpm leaf match (was a self-comparison) ([#147](https://github.com/GeiserX/tailscale-rs/issues/147)) ([a397cf6](https://github.com/GeiserX/tailscale-rs/commit/a397cf68cbdec05eaf4f07fed447d47ef052ddc2))
* **control-noise:** bound the handshake-response read; exact record cap ([#145](https://github.com/GeiserX/tailscale-rs/issues/145)) ([0fb48c1](https://github.com/GeiserX/tailscale-rs/commit/0fb48c1520e25343c9f85bb1fdd89074b76ba374))
* **derp:** drop short PeerGone/RecvPacket frames instead of panicking ([#143](https://github.com/GeiserX/tailscale-rs/issues/143)) ([09f747d](https://github.com/GeiserX/tailscale-rs/commit/09f747d65d8cae3e24966a7e007982ea37099d1b))
* **disco:** per-type version handling instead of whole-packet reject ([#144](https://github.com/GeiserX/tailscale-rs/issues/144)) ([5728c82](https://github.com/GeiserX/tailscale-rs/commit/5728c828fa3750c45f735ae1fa3e54a8f7ec2af1))
* **forwarder:** add global cross-port concurrent-flow cap (all-port mode) ([#140](https://github.com/GeiserX/tailscale-rs/issues/140)) ([7deaf87](https://github.com/GeiserX/tailscale-rs/commit/7deaf870ffb87f755fe92921624df8a49fedbea3))
* **netcheck:** map dropped STUN transaction to TimedOut instead of panic ([#146](https://github.com/GeiserX/tailscale-rs/issues/146)) ([fdfc199](https://github.com/GeiserX/tailscale-rs/commit/fdfc1996b36cc59752e47201ccac997aab37d902))
* **netstack:** guard handle recycling (ABA) on blocked-command replay ([#138](https://github.com/GeiserX/tailscale-rs/issues/138)) ([a617deb](https://github.com/GeiserX/tailscale-rs/commit/a617deb5b7a45e11fb255b7c9a3aa2d0da502e1e))
* **netstack:** make drain_tcp_closes dedup-safe (no panic on a repeated handle) ([#142](https://github.com/GeiserX/tailscale-rs/issues/142)) ([e9d0e09](https://github.com/GeiserX/tailscale-rs/commit/e9d0e09d0bf38e81fb1eb916c2414fe5e09b0324))
* **netstack:** reclaim autonomously-Closed accepted sockets (tsr-9ue) ([#141](https://github.com/GeiserX/tailscale-rs/issues/141)) ([5eeb11a](https://github.com/GeiserX/tailscale-rs/commit/5eeb11ae5a7f3adc16369d4782648c509aa878aa))

## [0.29.2](https://github.com/GeiserX/tailscale-rs/compare/v0.29.1...v0.29.2) (2026-06-12)


### Bug Fixes

* **magicdns:** forward non-A/AAAA/PTR qtypes + non-IN class instead of REFUSED ([#136](https://github.com/GeiserX/tailscale-rs/issues/136)) ([b08ef4a](https://github.com/GeiserX/tailscale-rs/commit/b08ef4aecb2f6a5f72827fd445e3500c465bbdf2))

## [0.29.1](https://github.com/GeiserX/tailscale-rs/compare/v0.29.0...v0.29.1) (2026-06-12)


### Bug Fixes

* **control-serde:** decode Go-faithful EnvType, TpmInfo, MapResponse health/messages ([#131](https://github.com/GeiserX/tailscale-rs/issues/131)) ([0d9654b](https://github.com/GeiserX/tailscale-rs/commit/0d9654b22ec4580a1cf9ec45b37378fbe46a2772))
* **control-serde:** use Cow for escape-prone text fields so JSON escapes decode ([#132](https://github.com/GeiserX/tailscale-rs/issues/132)) ([3c0f47d](https://github.com/GeiserX/tailscale-rs/commit/3c0f47def8565abb9ad912a4ba1864da28517f96))
* **control:** surface mid-session re-auth URL instead of dropping it ([#134](https://github.com/GeiserX/tailscale-rs/issues/134)) ([a2a34d1](https://github.com/GeiserX/tailscale-rs/commit/a2a34d1f40b815f221ca6b2209be953b926b6999))
* **magicsock:** add best-addr hysteresis to stop direct-path flapping ([#135](https://github.com/GeiserX/tailscale-rs/issues/135)) ([6866f3c](https://github.com/GeiserX/tailscale-rs/commit/6866f3c217494cd06a3d89d008b87870840f8f73))

## [0.29.0](https://github.com/GeiserX/tailscale-rs/compare/v0.28.3...v0.29.0) (2026-06-12)


### Features

* **runtime:** add accept_dns client preference gating the MagicDNS responder ([#124](https://github.com/GeiserX/tailscale-rs/issues/124)) ([427d5e0](https://github.com/GeiserX/tailscale-rs/commit/427d5e06d3b3cfdc1f755484cc330c5559b5a214))
* **runtime:** add Device::cert_pair — export the ACME leaf+chain + key as PEM ([#129](https://github.com/GeiserX/tailscale-rs/issues/129)) ([b66eb5a](https://github.com/GeiserX/tailscale-rs/commit/b66eb5a01fdbe6ac91225b8a6a02fa1ae0c5af98))
* **tunnel:** zero-pad transport payloads to a 16-byte boundary before sealing ([#122](https://github.com/GeiserX/tailscale-rs/issues/122)) ([db0a1fa](https://github.com/GeiserX/tailscale-rs/commit/db0a1fa4701514395de7fc200407d7ce327468cd))


### Bug Fixes

* **forwarder:** complete the exit SSRF guard (multicast/class-E) and cap concurrent UDP flows ([#117](https://github.com/GeiserX/tailscale-rs/issues/117)) ([a6c1f22](https://github.com/GeiserX/tailscale-rs/commit/a6c1f22b98021a65e7d4eb69698951a434ad679d))
* **netstack:** propagate TCP half-close via a ShutdownWrite command ([#120](https://github.com/GeiserX/tailscale-rs/issues/120)) ([ba306d9](https://github.com/GeiserX/tailscale-rs/commit/ba306d9c90494f112242170126301b3a27c96d76))
* **runtime:** route the union of peer AllowedIPs into the TUN host FIB ([#127](https://github.com/GeiserX/tailscale-rs/issues/127)) ([1ed5303](https://github.com/GeiserX/tailscale-rs/commit/1ed53036594c130e691c7a2dd7bbf43d38552b71))
* **tunnel:** jitter handshake-initiation retransmits like wireguard-go ([#123](https://github.com/GeiserX/tailscale-rs/issues/123)) ([c7d27b4](https://github.com/GeiserX/tailscale-rs/commit/c7d27b45e431208bc9220cf7b28561d8c1fccd38))
* **tunnel:** match wireguard-go anti-replay window and message-count ceilings ([#121](https://github.com/GeiserX/tailscale-rs/issues/121)) ([9b5a858](https://github.com/GeiserX/tailscale-rs/commit/9b5a8588698b7fa92b16c5e890044b13e9d2aad4))

## [0.28.3](https://github.com/GeiserX/tailscale-rs/compare/v0.28.2...v0.28.3) (2026-06-12)


### Bug Fixes

* **disco:** parse over-length Pong and non-multiple CallMeMaybe laxly for Go interop ([#115](https://github.com/GeiserX/tailscale-rs/issues/115)) ([98dd6ea](https://github.com/GeiserX/tailscale-rs/commit/98dd6ea2f1d2dfa4b0a17b1e96cf5e01e452f46f))
* **packetfilter:** match ICMP and other portless protocols IPs-only like Go ([#113](https://github.com/GeiserX/tailscale-rs/issues/113)) ([fa7fac4](https://github.com/GeiserX/tailscale-rs/commit/fa7fac4952cb59b76eadbd6760b5411c2de38515))
* **tka:** resolve forks against the real replayed weight, not an empty state ([#116](https://github.com/GeiserX/tailscale-rs/issues/116)) ([8ff99fd](https://github.com/GeiserX/tailscale-rs/commit/8ff99fd20ec504a0148b0d6431b8487f00c410b5))

## [0.28.2](https://github.com/GeiserX/tailscale-rs/compare/v0.28.1...v0.28.2) (2026-06-12)


### Bug Fixes

* **control:** back off map-poll reconnects and watchdog the long-poll read ([#109](https://github.com/GeiserX/tailscale-rs/issues/109)) ([96f9d9f](https://github.com/GeiserX/tailscale-rs/commit/96f9d9f4c192ffee91d31847d60a31f830e8a2ea))
* **netcheck:** bound the derp-map measurement with a report deadline and per-probe timeout ([#112](https://github.com/GeiserX/tailscale-rs/issues/112)) ([9cb2bce](https://github.com/GeiserX/tailscale-rs/commit/9cb2bceaa2809772f3eb969f3527930b65313649))
* **netstack:** reap idle/half-open TCP sockets and bound the accept backlog ([#111](https://github.com/GeiserX/tailscale-rs/issues/111)) ([555ee11](https://github.com/GeiserX/tailscale-rs/commit/555ee11ec7e4baab6b79d9745616acdfb400cd20))

## [0.28.1](https://github.com/GeiserX/tailscale-rs/compare/v0.28.0...v0.28.1) (2026-06-11)


### Bug Fixes

* **magicsock:** bound addr_to_disco attribution map in lockstep with the learned cap (anti-amplification) ([#105](https://github.com/GeiserX/tailscale-rs/issues/105)) ([57083ba](https://github.com/GeiserX/tailscale-rs/commit/57083bae3989c96f1be192195f0c64f8fa7d29b6))
* **tunnel:** bound handshake retransmits at REKEY_ATTEMPT_TIME (give up after MAX_TIMER_HANDSHAKES) ([#107](https://github.com/GeiserX/tailscale-rs/issues/107)) ([a534944](https://github.com/GeiserX/tailscale-rs/commit/a534944652d42779d204401aac172799812eb12e))

## [0.28.0](https://github.com/GeiserX/tailscale-rs/compare/v0.27.0...v0.28.0) (2026-06-11)


### Features

* **device:** add Device::set_accept_routes() — runtime accept-routes toggle (tsnet parity) ([#101](https://github.com/GeiserX/tailscale-rs/issues/101)) ([abd32ee](https://github.com/GeiserX/tailscale-rs/commit/abd32ee97a372f80fa0cb096f1497c4f4366bd53))


### Bug Fixes

* **derp:** handle Health/Restarting frames as non-fatal + jittered reconnect backoff (tsnet parity) ([#103](https://github.com/GeiserX/tailscale-rs/issues/103)) ([5bb6a3d](https://github.com/GeiserX/tailscale-rs/commit/5bb6a3db9df362ef45da501bd84a4a2edfe308d1))
* **magicsock:** cap inbound CallMeMaybe endpoints (anti-amplification) ([#104](https://github.com/GeiserX/tailscale-rs/issues/104)) ([43e501d](https://github.com/GeiserX/tailscale-rs/commit/43e501d4bb391918f6d24aa897ef40d6635ef1ca))

## [0.27.0](https://github.com/GeiserX/tailscale-rs/compare/v0.26.0...v0.27.0) (2026-06-11)


### Features

* **device:** add Device::set_hostname() — runtime hostname change (tsnet parity) ([#97](https://github.com/GeiserX/tailscale-rs/issues/97)) ([8a1522a](https://github.com/GeiserX/tailscale-rs/commit/8a1522a139f745c279893d697d1256b55bf89f7d))
* **device:** add Device::watch_ipn_bus() — unified IPN notification stream (tsnet parity) ([#99](https://github.com/GeiserX/tailscale-rs/issues/99)) ([dbf4c66](https://github.com/GeiserX/tailscale-rs/commit/dbf4c661a24b8be4e04b42e3546dfa7a5f9b4ac5))
* **ipn-bus:** surface running-node PopBrowserURL + de-thrash the consent-URL cell (tsnet parity) ([#100](https://github.com/GeiserX/tailscale-rs/issues/100)) ([09244c0](https://github.com/GeiserX/tailscale-rs/commit/09244c04a148db356179df98058696e1fc94d57b))

## [0.26.0](https://github.com/GeiserX/tailscale-rs/compare/v0.25.0...v0.26.0) (2026-06-11)


### Features

* **whois:** match cap-grants with a node-capability source (SrcIp::NodeCap) ([#95](https://github.com/GeiserX/tailscale-rs/issues/95)) ([69ec39a](https://github.com/GeiserX/tailscale-rs/commit/69ec39af2659afacbc78f7168c55530ade3d0466))

## [0.25.0](https://github.com/GeiserX/tailscale-rs/compare/v0.24.0...v0.25.0) (2026-06-11)


### Features

* **device:** add Device::set_advertise_exit_node() — runtime /0 exit advertisement ([#93](https://github.com/GeiserX/tailscale-rs/issues/93)) ([4441dd2](https://github.com/GeiserX/tailscale-rs/commit/4441dd2e9f27ec20b9cbb544b91dd33f1598cdf1))

## [0.24.0](https://github.com/GeiserX/tailscale-rs/compare/v0.23.0...v0.24.0) (2026-06-11)


### Features

* **whois:** flow-scoped peer-capability grants (CapMap) — retain cap-grants end to end ([#91](https://github.com/GeiserX/tailscale-rs/issues/91)) ([8c0bbac](https://github.com/GeiserX/tailscale-rs/commit/8c0bbacb5f03ff7c0bb899680e8899d48fa60cea))

## [0.23.0](https://github.com/GeiserX/tailscale-rs/compare/v0.22.1...v0.23.0) (2026-06-11)


### Features

* **status:** populate PeerStatus.Relay — the DERP region code (completes direct-vs-relay) ([#89](https://github.com/GeiserX/tailscale-rs/issues/89)) ([1bb1d50](https://github.com/GeiserX/tailscale-rs/commit/1bb1d5022802fe553e606bf12076599434de9647))

## [0.22.1](https://github.com/GeiserX/tailscale-rs/compare/v0.22.0...v0.22.1) (2026-06-11)


### Bug Fixes

* **tunnel:** enforce REJECT_AFTER_MESSAGES — volume-aware rotation, non-panicking nonce ceiling ([#87](https://github.com/GeiserX/tailscale-rs/issues/87)) ([7ccc366](https://github.com/GeiserX/tailscale-rs/commit/7ccc3665e4aff872b38533304b74a21da97b62c9))

## [0.22.0](https://github.com/GeiserX/tailscale-rs/compare/v0.21.2...v0.22.0) (2026-06-11)


### Features

* **device:** add Device::ping_disco() — true on-demand disco ping with fresh RTT ([#85](https://github.com/GeiserX/tailscale-rs/issues/85)) ([f6b465d](https://github.com/GeiserX/tailscale-rs/commit/f6b465d7f93698bfeeccf1fa7de7d7e16caf4ad9))

## [0.21.2](https://github.com/GeiserX/tailscale-rs/compare/v0.21.1...v0.21.2) (2026-06-11)


### Bug Fixes

* **tka:** match Go's rotation/credential verify — recurse wrapping key, drop synthetic pubkey bind ([#83](https://github.com/GeiserX/tailscale-rs/issues/83)) ([1f91f03](https://github.com/GeiserX/tailscale-rs/commit/1f91f03ab66cdfe4fbadd69013b11d8c786cacc2))

## [0.21.1](https://github.com/GeiserX/tailscale-rs/compare/v0.21.0...v0.21.1) (2026-06-11)


### Bug Fixes

* **keys,http:** stop panicking on malformed control wire input (parse errors, not unwinds) ([#81](https://github.com/GeiserX/tailscale-rs/issues/81)) ([0a4970f](https://github.com/GeiserX/tailscale-rs/commit/0a4970f069fbe977436a801c69e763c743e7eb0f))

## [0.21.0](https://github.com/GeiserX/tailscale-rs/compare/v0.20.0...v0.21.0) (2026-06-11)


### Features

* **device:** add Device::direct_path() — underlay direct path + RTT (tsnet parity) ([#79](https://github.com/GeiserX/tailscale-rs/issues/79)) ([a187d00](https://github.com/GeiserX/tailscale-rs/commit/a187d0064130d4ce37196a1e992103e2024db565))

## [0.20.0](https://github.com/GeiserX/tailscale-rs/compare/v0.19.0...v0.20.0) (2026-06-11)


### Features

* **status:** surface per-peer current direct endpoint (CurAddr) in Status ([#77](https://github.com/GeiserX/tailscale-rs/issues/77)) ([6dc0d30](https://github.com/GeiserX/tailscale-rs/commit/6dc0d30d83fc7c523fd16d38937f4d3a224a4c9d))

## [0.19.0](https://github.com/GeiserX/tailscale-rs/compare/v0.18.2...v0.19.0) (2026-06-11)


### Features

* **device:** add Device::set_advertise_routes() runtime EditPrefs (tsnet parity) ([#75](https://github.com/GeiserX/tailscale-rs/issues/75)) ([def7e46](https://github.com/GeiserX/tailscale-rs/commit/def7e46981e98e68bb6dd2d87da7354822f77edb))

## [0.18.2](https://github.com/GeiserX/tailscale-rs/compare/v0.18.1...v0.18.2) (2026-06-11)


### Bug Fixes

* **control:** apply peers_changed_patch alongside a co-occurring full/delta peer set ([#72](https://github.com/GeiserX/tailscale-rs/issues/72)) ([587e2ae](https://github.com/GeiserX/tailscale-rs/commit/587e2ae315a0102731ac09890e64ea6cfd03b3c1))

## [0.18.1](https://github.com/GeiserX/tailscale-rs/compare/v0.18.0...v0.18.1) (2026-06-11)


### Bug Fixes

* **derp:** keep home region sticky on same-region re-measure; stop connect() panicking on transient failures ([#69](https://github.com/GeiserX/tailscale-rs/issues/69)) ([2a15b18](https://github.com/GeiserX/tailscale-rs/commit/2a15b18143e17f9da619d80b6c7a5014126f30e5))
* **magicsock:** re-ping direct paths before trust lapses; bound the in-flight ping map ([#71](https://github.com/GeiserX/tailscale-rs/issues/71)) ([e7afad9](https://github.com/GeiserX/tailscale-rs/commit/e7afad93997708148746224c05031cc0ddf126e1))

## [0.18.0](https://github.com/GeiserX/tailscale-rs/compare/v0.17.0...v0.18.0) (2026-06-11)


### Features

* **device:** add set_dns, dial_udp, and pop_browser_url accessors (tsnet parity) ([#68](https://github.com/GeiserX/tailscale-rs/issues/68)) ([5f8e5d1](https://github.com/GeiserX/tailscale-rs/commit/5f8e5d103ee7cbe0dd0fd3888733bd9854887abe))


### Bug Fixes

* **tunnel,control:** bound netmap/control frames, reject equal-timestamp handshake replay ([#66](https://github.com/GeiserX/tailscale-rs/issues/66)) ([4aaac31](https://github.com/GeiserX/tailscale-rs/commit/4aaac31f65430cc1e4d7356b981b7dc2c942753e))

## [0.17.0](https://github.com/GeiserX/tailscale-rs/compare/v0.16.0...v0.17.0) (2026-06-11)


### Features

* **tsnet:** shields-up (block_incoming) — refuse inbound peer connections ([#63](https://github.com/GeiserX/tailscale-rs/issues/63)) ([b4fdb9e](https://github.com/GeiserX/tailscale-rs/commit/b4fdb9e23a5be818a3ab2494e2d960b4ce387b73))

## [0.16.0](https://github.com/GeiserX/tailscale-rs/compare/v0.15.0...v0.16.0) (2026-06-11)


### Features

* **ts_runtime:** TKA verify-and-log seam in peer_tracker ([#136](https://github.com/GeiserX/tailscale-rs/issues/136), observe-only) ([#62](https://github.com/GeiserX/tailscale-rs/issues/62)) ([acc70ee](https://github.com/GeiserX/tailscale-rs/commit/acc70eea3ba39516faf5f0927e324aa83bf98a61))
* **tsnet:** Device::netcheck() net-report accessor (Go netcheck.Report / tnet netcheck) ([#60](https://github.com/GeiserX/tailscale-rs/issues/60)) ([e30a4be](https://github.com/GeiserX/tailscale-rs/commit/e30a4be26a1cc795f3414858eeb6cc344cee40e5))

## [0.15.0](https://github.com/GeiserX/tailscale-rs/compare/v0.14.0...v0.15.0) (2026-06-10)


### Features

* **tsnet:** Device::dns_config() accessor (Go nm.DNS / tnet dns status) ([#59](https://github.com/GeiserX/tailscale-rs/issues/59)) ([7a4ff31](https://github.com/GeiserX/tailscale-rs/commit/7a4ff3144cd5e156ad7dc0c1a97c435abd018c53))


### Bug Fixes

* **release:** bump inter-crate pins to 0.14.0 + auto-bump them in future releases ([#57](https://github.com/GeiserX/tailscale-rs/issues/57)) ([a33e5bc](https://github.com/GeiserX/tailscale-rs/commit/a33e5bcbce036773bf684e16f0532899f49d0e86))

## [0.14.0](https://github.com/GeiserX/tailscale-rs/compare/v0.13.0...v0.14.0) (2026-06-10)


### Features

* **ts_control:** /machine/tka/bootstrap Noise RPC (genesis AUM fetch) ([#55](https://github.com/GeiserX/tailscale-rs/issues/55)) ([2e51d5e](https://github.com/GeiserX/tailscale-rs/commit/2e51d5e6cfe61cd7ed3d4b73554e7f47fc9b4806))
* **ts_runtime:** wire TKA bootstrap+sync into ControlRunner (observe-only) ([#56](https://github.com/GeiserX/tailscale-rs/issues/56)) ([5f42811](https://github.com/GeiserX/tailscale-rs/commit/5f42811ae08e459de67ff716f6418542e76289ea))

## [0.13.0](https://github.com/GeiserX/tailscale-rs/compare/v0.12.0...v0.13.0) (2026-06-10)


### ⚠ BREAKING CHANGES

* **ts_keys:** zeroize private keys on drop, drop Copy (tsr-9nu) ([#39](https://github.com/GeiserX/tailscale-rs/issues/39))

### Features

* **runtime:** add Device::file_targets() Taildrop send-target enumeration ([#47](https://github.com/GeiserX/tailscale-rs/issues/47)) ([b0bcb13](https://github.com/GeiserX/tailscale-rs/commit/b0bcb13ea8d667001f1e8aad8ca1e7fb1d89fae1))
* **status:** retain per-peer online/last_seen (Go PeerStatus.Online) ([#45](https://github.com/GeiserX/tailscale-rs/issues/45)) ([651d091](https://github.com/GeiserX/tailscale-rs/commit/651d09193f1a01efbc06b5ec9253b8a8b5fd3145))
* **ts_control:** /machine/tka/sync Noise RPC client (offer + send) ([#50](https://github.com/GeiserX/tailscale-rs/issues/50)) ([08b22e1](https://github.com/GeiserX/tailscale-rs/commit/08b22e14e9463b97bb77a90439d16d60010c6c71))
* **ts_keys:** zeroize private keys on drop, drop Copy (tsr-9nu) ([#39](https://github.com/GeiserX/tailscale-rs/issues/39)) ([bf429a0](https://github.com/GeiserX/tailscale-rs/commit/bf429a09b44b8df952727aaf03c44b7f2d90a36b))
* **ts_tka:** AUM-chain sync — store + SyncOffer + MissingAUMs ([#49](https://github.com/GeiserX/tailscale-rs/issues/49)) ([1666319](https://github.com/GeiserX/tailscale-rs/commit/1666319e18924db1f88f7e4f8aa3727fa392a3a7))
* **ts_tka:** decode AUMs from CBOR (Aum::from_cbor) ([#48](https://github.com/GeiserX/tailscale-rs/issues/48)) ([e753e05](https://github.com/GeiserX/tailscale-rs/commit/e753e054db0148f3584cbc8758c7fc61da2b17de))
* **ts_tka:** port Go StaticValidate cluster + last-key guard (consensus parity) ([#41](https://github.com/GeiserX/tailscale-rs/issues/41)) ([25e604c](https://github.com/GeiserX/tailscale-rs/commit/25e604c33e6b465f7e3388056982098b9d1db932))
* **ts_tka:** type-enforce AUM signature verification (VerifiedAumChain, [#7](https://github.com/GeiserX/tailscale-rs/issues/7) MUST-1) ([#40](https://github.com/GeiserX/tailscale-rs/issues/40)) ([5c6747f](https://github.com/GeiserX/tailscale-rs/commit/5c6747f61b45c877ef47946a184959a54c0bfa99))
* **tsnet:** Device::dial/dial_tcp/listen_packet string-address entry points ([#42](https://github.com/GeiserX/tailscale-rs/issues/42)) ([6e7a3d9](https://github.com/GeiserX/tailscale-rs/commit/6e7a3d9276a6f00f7ddd97eeb8c2ac63de4a5073))
* **tsnet:** TailscaleIPs/CertDomains/MagicDNSSuffix self-identity accessors ([#44](https://github.com/GeiserX/tailscale-rs/issues/44)) ([2f065cd](https://github.com/GeiserX/tailscale-rs/commit/2f065cd7d20aff45d57246c87c7fd6cc1baeb490))


### Bug Fixes

* **tsnet:** bind UDP local socket on the remote's address family (dial/listen_packet) ([#46](https://github.com/GeiserX/tailscale-rs/issues/46)) ([719d18b](https://github.com/GeiserX/tailscale-rs/commit/719d18b1b83e87a953e094a11b28127d0bd868bb))

## [0.13.0](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.13.0) - 2026-06-10

### Security
- **Private keys now zeroize on drop and are no longer `Copy` (tsr-9nu).** The private-key newtypes
  (`NodePrivateKey`, `MachinePrivateKey`, `DiscoPrivateKey`, `NetworkLockPrivateKey` — and the
  keypairs that embed them) now derive `zeroize::ZeroizeOnDrop`, so their 32-byte secret is wiped
  from memory when the last owner drops, and they **drop `Copy`** so the secret can no longer be
  silently bit-copied to scattered stack/heap locations the zeroizer can never reach. This makes
  the `NodeState`/`PersistState` doc promise ("the dedicated key types are zeroized in memory on
  drop") actually true — previously the types had no `Drop` at all. Public keys are unchanged: they
  keep `Copy` and the full `zerocopy` (`FromBytes`/`IntoBytes`) wire surface, because they are not
  secret. Mirrors Go's `key` package, where private-key material is held in non-copied value types
  and a private key's `Public()` derivation takes a pointer receiver.
  - **Breaking (minor, source-level):** `*PrivateKey: Copy` is removed and `PrivateKey::public_key()`
    now takes `&self` instead of `self`. Existing `key.public_key()` calls are unaffected (the
    receiver widened). Code that *relied* on implicit copies of a private key must now `.clone()`
    explicitly. Private keys are also no longer `zerocopy::FromBytes`/`IntoBytes`; construct them
    from a `[u8; 32]` via `From<[u8; 32]>` (or `FromStr`) rather than `read_from_bytes`.
  - No new dependency (zeroize was already a dep for the ACME key; only its `derive` feature is
    added). Adds a behavioral regression test that `Zeroize::zeroize` wipes the secret to zero.

## [0.12.0](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.12.0) - 2026-06-10

### Added
- **`Device::rebind()`** — re-bind the underlay UDP socket after a network/link change (Wi-Fi
  switch, sleep/wake), the Rust analog of Go magicsock's `Conn.Rebind()` + `resetEndpointStates`
  (daemon ask #4 / tsr-9cs). The embedder owns *when* to call it (it watches the OS for link
  changes — there is no built-in monitor); the engine re-binds the socket (same-port-preferred →
  ephemeral fallback, IPv4-only invariant preserved) and invalidates the stale local NAT mapping:
  learned reflexive (STUN) addresses and every peer's *confirmed* direct path are cleared while
  candidate endpoints are kept, so peers re-probe over the new socket and relay over DERP (never a
  direct host dial) until a path re-confirms. Peers, control, the netmap, disco keys, and DERP are
  untouched; WireGuard sessions survive. No-op when the underlay is inert (DERP-only). Internally
  `MagicSock`'s socket moved behind a `Mutex<Arc<UdpSocket>>` (the `RebindingUDPConn` pattern) so the
  swap is atomic; no new dependency. New public API → minor bump.

## [0.11.0](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.11.0) - 2026-06-10

### Fixed
- **Receive-triggered rekey (#26), and the receive expiry tightened 240→180s.** The fork previously
  rekeyed only on outbound `Peer::send`, so a mostly-inbound, send-idle session had nothing to
  refresh its keys — which forced a lenient 240s receive expiry (`REJECT_AFTER_TIME_RECV`) instead of
  the spec 180s. Added receive-triggered rekey mirroring Go wireguard-go's `keepKeyFreshReceiving`:
  on a successfully-decrypted inbound packet, if **we were the initiator** of the current keypair and
  it is older than 165s (`RejectAfterTime − KeepaliveTimeout − RekeyTimeout`), enqueue a fresh
  handshake — **initiator-only** (the responder must not, or both ends initiate at once), one-shot
  per keypair. With this in place an inbound session rehandshakes ~15s before its keys hard-expire, so
  `REJECT_AFTER_TIME_RECV` is now the spec `REJECT_AFTER_TIME` (180s). The Go handshake KAT stays
  byte-exact.
- **Tailnet-Lock `AumState` nil-vs-empty CBOR (Go interop).** A checkpoint with a nil
  `DisablementValues`/`Keys` must encode as CBOR null `0xf6` (Go), not an empty array `0x80`; the
  divergence changed the checkpoint `Hash`/chain head vs Go on the replay path (the shipped verify
  path was never affected). Found by a crypto audit cross-validating AUM `Hash`/`SigHash`/`Serialize`
  against a real Go run.

### Changed (source-breaking → minor bump)
- **`tka::AumState.{disablement_values,keys}` are now `Option<Vec<…>>`** (were `Vec<…>`), so a nil
  slice (Go's zero value) is representable and encodes as CBOR null — fixing the interop bug above.
  `None` = Go nil = `0xf6`; `Some(vec)` = array.

### Added / internal
- ts_tka crypto audit: a Go-produced `AUM.Hash`/`SigHash`/`Serialize` golden + the
  `aum_hash_sighash_matches_go_golden` KAT (closes the prior "no Go `AUM.Hash()` pinned" gap);
  `CRYPTO_VERIFICATION_STATUS.md`/`CRYPTOGRAPHY.md` axis B updated.
- Two review-code! passes' fixes (observed-route learning extracted + tested; doc/comment
  clarifications) and a clearer exit-node "not full-tunnel" warning + `Config::exit_node` doc note
  distinguishing full-tunnel egress from reaching a peer's port.

## [0.10.0](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.10.0) - 2026-06-10

### Fixed
- **Handshake no longer rejected for a non-zero `mac2` (cookie MAC) (#23).** `MACReceiver::verify_macs`
  rejected any inbound handshake carrying a non-zero `mac2`. Per WireGuard, a peer sends a non-zero
  `mac2` when replying to a `CookieReply` the receiver issued under load — so this deterministically
  failed the handshake for a correct peer that sends `mac2`, a real interop bug that can surface as
  `handshake failed to complete`. This fork's responder never issues `CookieReply`s (it holds only a
  `mac1_key`, no cookie secret/state), so it has nothing to verify `mac2` against: the WireGuard-correct
  behavior is `mac1` is the authenticator, `mac2` is ignored — matching wireguard-go (checks `mac2`
  only when `UnderLoad`) and boringtun (only while a cookie is active). `mac1` verification is
  unchanged. The Go handshake KAT still passes byte-for-byte.

### Added
- **`tka::Authority::from_chain` / `from_forked_chain` — the AUM-chain replayer (#7).** Derives a
  trusted-key `State`/`Authority` by replaying a chain of `Aum`s (chunk 1A, v0.9.0, added the `Aum`
  type + byte-exact CBOR). `apply_verified_aum` folds each AUM (Go `State.applyVerifiedAUM`:
  parent-hash chain check, genesis-kind guard, per-kind key mutation, checkpoint StateID match);
  `pick_next_aum` resolves a fork by Go `tka.pickNextAUM`'s rules (signature weight → `RemoveKey`
  preference → lowest hash) — a total, deterministic comparator so all nodes select the same active
  branch; `weight` sums distinct trusted signers' votes. The consensus logic was reviewed
  rule-by-rule against Go v1.100.0. No production caller yet (the verify-and-log seam + the
  `/machine/tka/sync` RPC are the remaining #7 chunks); the client verify path is unchanged. Minor
  bump (additive public API).

## [0.9.0](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.9.0) - 2026-06-10

### Added
- **`tka::Aum` + `AumKey`/`AumState`/`AumSignature`** — the acquisition-side AUM (Authority Update
  Message) type and its canonical CBOR serialization, mirroring Go `tka.AUM`/`tka.Key`/`tka.State`/
  `tkatype.Signature`. `Aum::serialize`/`hash`/`sig_hash` match Go `AUM.Serialize`/`Hash`/`SigHash`
  byte-for-byte (BLAKE2s-256 over CTAP2 CBOR; `sig_hash` omits the signatures field). This is the
  first chunk of Tailnet-Lock verify-and-log (#7) — the prerequisite for the chain replayer that
  will derive a trusted-key `Authority` from a control-synced chain. The client verify path
  (`Authority::node_key_authorized`) is unchanged.
- Byte-exactness is **proven, not assumed**: new tests reproduce the literal `[]byte` vectors from Go
  `tka/aum_test.go` `TestSerialization` and assert identical canonical bytes. (This caught a real
  encoding subtlety — a non-`omitempty` nil `[]byte` field encodes as CBOR null `0xf6`, not an empty
  byte string.) Both the `NodeKeySignature` and `Aum` CBOR paths are now cross-validated against Go.

### Changed (source-breaking → minor bump)
- **`tka::cbor::Value` gains `Null` and `TextMap` variants.** The enum is public and not
  `#[non_exhaustive]`, so an external exhaustive `match` on it must add arms — hence a minor bump.
  `Null` encodes CBOR null (`0xf6`) for nil non-`omitempty` fields; `TextMap` encodes
  `map[string]string` with CTAP2 bytewise-lexical key ordering.

## [0.8.1](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.8.1) - 2026-06-10

### Fixed
- **Peers with no netmap DERP home region are now reachable over DERP (#24).** A peer whose netmap
  entry carried no home region (`derp_region == None`) was given **no underlay route at all** — the
  route updater skipped it, so the outbound router dropped every WireGuard packet to it, handshake
  included. The failure was symmetric (the dataplane's only egress is the underlay route table, so we
  could neither initiate to nor respond to such a peer) and presented as a 30s dial timeout. This is
  the live blocker for routing through a NAT'd peer on a self-hosted control plane (e.g. Headscale)
  that doesn't echo `preferred_derp`. DERP is the connectivity floor in Tailscale; this restores it.
  When the netmap supplies no region, the relay region is now inferred — mirroring Go magicsock's
  `c.derpRoute`: an **observed route** (a region we have actually received a DERP frame from the peer
  on — it is demonstrably listening there), else our **own current home region** as a bounded,
  interop-safe last resort (it rendezvouses a co-regional peer even when control never echoes the
  peer's region; if the peer is not on that region the DERP server simply drops the relayed frame —
  no host dial, no leak). The inference is gated on the region having a live transport task and is
  consulted both for the WireGuard underlay route and for the `CallMeMaybe` direct-path prompt, so a
  no-region peer also gets its direct-path upgrade attempted instead of being silently skipped.
  Anti-leak posture preserved: the inferred region only ever resolves to a DERP transport (never the
  direct host-dial path). Observed routes are pruned to the live netmap. Patch bump (internal
  route-layer change; no public API change).

## [0.8.0](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.8.0) - 2026-06-10

### Added
- **`Device::new_with_secret(&Config, Option<secrecy::SecretString>)`** — a back-compat secret-typed
  constructor for embedders that hold the registration auth key as a `secrecy::SecretString` (e.g. a
  daemon that keeps the key zeroized end-to-end). The caller no longer has to expose the secret into
  a plain `String` at the engine boundary. `Device::new(Option<String>)` is unchanged. The engine
  still resolves the key to a `String` internally for registration (so this closes the *caller's*
  plaintext window, not the engine's internal handling — engine-side key zeroization is tracked
  separately). Adds a `secrecy` dependency (pure-Rust, no aws-lc/openssl/ring — the ring-only egress
  invariant is preserved) and re-exports `tailscale::SecretString`. Minor bump (additive public API).
- **`docs/LIVE_SETTABLE_PREFS.md`** — documents which `Device` prefs are mutable on a running device
  (`set_exit_node`, `set_serve_config`, `logout`) vs which require a `Device::new` rebuild.

## [0.7.3](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.7.3) - 2026-06-10

### Fixed (security)
- **SSH session-recording policy is now enforced (closed a silent bypass).** The SSH server
  (`ssh` feature) parsed an `SSHAction`'s `recorders` / `on_recording_failure` / `hold_and_delegate`
  off the wire but dropped them in the domain conversion, so a control policy demanding *"record this
  session or refuse it"* was silently downgraded to a plain accept. Those fields are now carried into
  the domain action, and the server applies a **fail-closed gate**: when a matched rule requires
  recording (non-empty `recorders`) but no recorder transport is available, the session is **refused**
  (with the policy's `reject_session_with_message` if set). This matches Go `tailssh`'s posture when
  reject-on-failure is configured — a turnkey server with no recorder can only honor a record-required
  policy by refusing. A rule carrying `hold_and_delegate` (check-mode) is likewise not silently
  accepted. The common no-recording path (empty `recorders`) is unchanged. *Deferred to a follow-up:*
  the recorder transport itself (dial recorders + asciinema/CastV2 PTY stream), after which the
  interim fail-closed relaxes to Go's fail-open-unless-reject-on-failure default; and the
  `hold_and_delegate` delegate round-trip.

## [0.7.2](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.7.2) - 2026-06-10

### Fixed
- **Session-lifetime correctness (internal; no public API change).** Four fixes surfaced during the
  #20/#21 handshake-race review:
  - **`confirm()` now bounds the tentative responder session** — it takes the current time and
    rejects (returns `None`, slot intact, no id leak) when the not-yet-confirmed responder session
    is past its receive expiry, so a delayed or replayed (but still AEAD-valid) transport packet can
    no longer activate a stale responder session arbitrarily later. Mirrors WireGuard bounding a
    not-yet-confirmed keypair by the reject-after time on the receive path.
  - **`get_recv` previous-session expiry fix** — the `recv_prev` branch checked the *current*
    session's expiry instead of the previous one's, so it could return an expired previous session
    (or drop a still-valid one).
  - **Receive-session id leak fixed** — when a transmit session expired and the session state reset,
    the receive sessions were dropped without freeing their ids from the id map (an unreclaimable
    leak that accumulates on long-lived hosts). The reset now routes through the id-freeing path.
  - **WireGuard timer constants** — the inline `120`/`240`-second magic numbers are now named
    `REKEY_AFTER_TIME` (120s) and `REJECT_AFTER_TIME` (180s, the spec value), applied to the
    transmit side (self-correcting: an outbound send past this age triggers a fresh handshake). The
    receive bound is deliberately kept at a more lenient `REJECT_AFTER_TIME_RECV` (240s): this fork
    triggers rekey only on outbound traffic (no receive-triggered rekey yet), so a strict 180s
    receive bound would silently drop inbound traffic on a send-idle, mostly-inbound session.
    Tightening the receive bound to 180s is gated on adding a receive-triggered rekey.

## [0.7.1](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.7.1) - 2026-06-10

### Fixed
- **Simultaneous-initiation handshake race no longer wedges relay-only peers (closes #20).** Two
  peers reachable only via a DERP relay (no direct path) that initiated at the same cadence
  deterministically failed to ever complete a handshake: `Handshake::respond` unconditionally
  overwrote an in-flight `Initiated` with `Responded`, so the peer's later `HandshakeResponse` failed
  `finish()`'s state guard → `handshake failed to complete` + `session not found` looped every ~5.5s
  forever. A direct path's timing jitter masks this; a relay-only idle path removes the jitter and the
  race becomes the steady state. Fixed by mirroring canonical WireGuard (wireguard-go / boringtun /
  kernel — none of which use a deterministic public-key tie-break, which would be interop-unsafe):
  the per-peer handshake now retains **both** an in-flight initiator slot **and** a responder slot at
  once, so an inbound initiation no longer destroys our pending one. Both handshakes complete; the
  responder session stays provisional (send-disabled) until a confirming transport packet; the
  existing receive-session rotation converges them. We always respond to a peer's `msg1`, so interop
  with real wireguard-go/Tailscale/kernel peers is unchanged (the Go transport-key KAT still passes
  byte-for-byte). Internal change only — no public API change.

## [0.7.0](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.7.0) - 2026-06-09

### Added
- **Persistent-keepalive (per-peer, default 25s, opt-in) + a periodic dataplane tick, so an idle
  DERP-relayed session no longer wedges.** A purely event-driven WG endpoint advances its timers
  only on packet send/recv, so an idle tunnel went silent ~10s after the last packet and the
  dataplane then blocked forever on I/O with no timer wakeup; the NAT/relay mapping went cold and
  the next dial could never re-handshake (504 until process restart). Two parts, both required:
  (1) a per-peer persistent keepalive that re-arms **unconditionally** (not gated on inbound
  traffic) and, after a full interval of *outbound* silence, emits one empty authenticated data
  packet to hold the path/NAT/relay mapping warm — it fires at or before the interval (no upward
  jitter) to stay under the ~30s UDP NAT floor, and does **not** advance the data-sent timers; and
  (2) a clock-driven periodic tick that services the endpoint even with zero traffic, so the
  keepalive timer actually fires on a truly idle tunnel. Opt-in via the new
  **`PeerConfig::persistent_keepalive_interval: Option<Duration>`** (mirroring Tailscale's per-peer
  `KeepAlive=true` → 25s for relayed/exit peers); `None` preserves the prior purely-reactive
  behavior. **API note:** this **adds a public field to `PeerConfig`** (and threads through
  `Config`) — a source-visible, non-breaking API addition, hence the **minor** version bump
  (0.6.10 → 0.7.0). Scope: this fixes the idle→dial case; it does **not** make rekey timer-driven, so
  a tunnel kept alive *solely* by keepalives with zero application traffic past `REKEY_AFTER_TIME`
  is a separate, not-yet-addressed case (see `docs/IDLE-WEDGE-RESEARCH.md`).

### Verification / hardening (no runtime behavior change)
- **Cryptographic-verification tooling.** Added a direct **BLAKE2s-256 known-answer test** (the one
  primitive previously lacking a direct KAT — 8 unkeyed + 7 keyed vectors incl. the 16-byte
  `Blake2sMac<U16>` cookie-MAC short-key path), a **dudect constant-time leakage-detection bench**
  over the AEAD tag-verify path (informational, not CI-gated), a **`cargo-fuzz` target for the
  Tailnet-Lock CBOR decoder** plus a stable-CI smoke test asserting the panic-free / fail-closed
  invariant and a Go `fxamacker/cbor` differential oracle, and **`docs/CRYPTO_VERIFICATION_STATUS.md`**
  (a four-axis framing: artifact authenticity / implementation correctness / protocol security /
  side-channel). Reconciled `docs/CRYPTOGRAPHY.md` §6 with the lockfile (the data plane rides
  `x25519-dalek 3.0.0-rc.0` → `curve25519-dalek 5.0.0-rc.0`, not the previously-documented 4.1.3).

## [0.6.10](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.10) - 2026-06-09

### Fixed
- **Incremental peer patches (`MapResponse.peers_changed_patch`) are now applied instead of
  dropped.** The map-stream decoder logged and discarded these patches, so the per-peer updates
  control sends mid-session — chiefly a peer's UDP endpoints and home DERP region when an idle peer
  re-establishes connectivity — never reached the netmap. magicsock kept stale endpoints and could
  not re-handshake the moved peer, wedging idle sessions. Patches now surface as a new
  `PeerUpdate::Patch` and are merged in the peer tracker: each patch is looked up by node id (an
  unknown id is ignored — a patch never creates a node), only the fields it carries are merged onto
  the existing node, and the tailnet-lock gate is re-run before upsert so a key-rotation patch
  cannot bypass TKA (a patch whose new signature fails verification evicts the peer, fail-closed). A
  full/delta resync in the same response still takes precedence.
- **macOS TUN bring-up no longer fails with "No such file or directory (os error 2)".** The host
  networking layer invoked `route(8)` at `/usr/sbin/route`, which is the Linux/iproute2 location and
  does not exist on macOS (macOS ships `route(8)` in `/sbin`). The missing binary made every route
  installation fail with `ENOENT`, which the TUN actor treats as fatal and fail-closes — so the TUN
  interface never came up. Corrected to `/sbin/route`. (`scutil(8)` was already correct.)

## [0.6.9](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.9) - 2026-06-09

### Fixed
- **Netmap decode now tolerates `null` for every sequence/map field (Go `omitempty` ↔ Rust).** Go
  marshals empty slices/maps as JSON `null`, so a control plane (notably an IPv6-off Headscale)
  sends `null` for array fields the client modeled as required sequences — failing the netmap decode
  with `invalid type: null, expected a sequence`/`expected a map` and looping the map-poll stream
  forever. v0.6.8 fixed only `Node.addresses`; this is the systematic pass. Rather than annotate
  each field (the per-field approach is what let the gap recur), `null` tolerance is now applied at
  the **struct level** via `#[serde_with::apply]` on every type on the deserialized netmap path —
  `Node`, `MapResponse`, `DNSConfig`/`Resolver`, `DerpMap`/`Region`/`HomeParams`, `SSHPolicy` and
  its nested rules, `ControlDialPlan`, and the `ts_packetfilter_serde` filter/cap-grant types — so
  any `Vec`/map field added later is covered automatically. `null`, `[]`/`{}`, and a populated
  container are accepted interchangeably; `Option<…>` fields (whose `null`/absence means *unchanged
  from the prior poll*, e.g. `peers`, `packet_filter` singular) are deliberately left untouched.
  Regression tests decode a full `MapResponse` + peer `Node` + `DNSConfig`, a DERP map, an SSH
  policy, a packet filter, and a dial plan with `null` everywhere a sequence/map is expected.

## [0.6.8](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.8) - 2026-06-09

### Fixed
- **Netmap deserialization against IPv4-only control planes.** `Node.Addresses` was modeled as a
  fixed 2-tuple `(Ipv4Net, Ipv6Net)`, but the wire field (Go `tailcfg.Node.Addresses`) is a
  variable-length `[]Prefix`. A node on an **IPv6-off** tailnet (e.g. a self-hosted Headscale with
  IPv6 disabled) is assigned only an IPv4 prefix, so the netmap stream failed to parse with
  `invalid length 1, expected a tuple of size 2`, looping forever and never bringing the device up.
  `addresses` is now a `Vec<ipnet::IpNet>`; the domain `Node` derives its v4 identity from the first
  IPv4 prefix and an optional v6 from the first IPv6 prefix (a synthesized `::/128` placeholder when
  the tailnet is IPv4-only — never read in that mode). Dual-stack tailnets are unaffected. Regression
  tests cover v4-only, dual-stack, and the raw single-address JSON decode.

## [0.6.7](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.7) - 2026-06-09

### Added
- **Re-export `TransportMode` and `TunConfig` from the crate facade**, and a chainable
  **`Config::use_tun(name, mtu)`** builder. `Config::transport_mode` was already public, but the
  `TransportMode`/`TunConfig` types were only reachable via `ts_control::`, forcing a downstream
  crate that uses only the `tailscale` facade to add a direct `ts_control` dependency just to select
  TUN mode. Now `tailscale::TransportMode` / `tailscale::TunConfig` are exported, and
  `Config::default().use_tun(Some("tailscale0".into()), None)` sets `transport_mode` to
  `Tun(TunConfig { name, mtu })` in one call. Additive and backward-compatible; TUN mode still
  requires root/`CAP_NET_ADMIN` and the engine `tun` feature.

## [0.6.6](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.6) - 2026-06-08

### Added
- **`Config::allow_http_key_fetch`** (default `false`) — opt into fetching the control server's
  machine public key (`GET /key`) over plain **http** when the control URL is `http://`. The `/key`
  bootstrap was previously always upgraded to `https`, so a node could not register against a
  control plane that only serves plain http (e.g. a self-hosted Headscale on an `http://host:port`
  LAN endpoint / NodePort with no TLS) even though the rest of the control connection already honors
  the `http` scheme — registration failed at the key fetch with a `ConnectToControlServer` network
  error. Set this `true` for such a deployment (safe only over a trusted network path; no effect on
  `https://` control URLs). Replaces the build-time-only `insecure-keyfetch` feature with a runtime
  per-deployment knob; the feature still works as an unconditional build override.

### Changed
- **Crate package names renamed to a `geiserx_` namespace for crates.io publication.** The bare
  `ts_*` package names collide with unrelated crates already on crates.io (names are global +
  permanent there), so every publishable workspace crate is renamed: the facade `tailscale-rs` →
  `geiserx_tailscale`, and each `ts_*` → `geiserx_ts_*` (e.g. `ts_control` → `geiserx_ts_control`).
  **Library (import) names are unchanged** — each crate keeps `[lib] name = "ts_control"` etc., so
  `use tailscale::…` / `use ts_control::…` and all source code are unaffected; only the published
  package names and the `package = "…"` keys in `[workspace.dependencies]` change. The four internal
  `publish = false` crates (`checks`, `ts_cli_util`, `ts_devtools`, `ts_test_util`) are untouched.

## [0.6.5](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.5) - 2026-06-08

### Added
- **`Device::logout()` — deregister this node from the control plane** (the equivalent of Go
  `tsnet`'s `LocalClient.Logout`). Re-`POST`s `/machine/register` with the node's current node key
  and a backdated `expiry`, which control honors by expiring the node now: it drops out of every
  peer's netmap and must re-register to rejoin. This matters for **non-ephemeral** nodes, which
  otherwise linger in the tailnet (visible to peers, counting against the machine limit) for ~24h
  after the process exits. It is a control-plane state change only — the local datapath is untouched
  (tear down via `Device::shutdown`), the on-disk node key is not deleted (re-registering with it is
  the re-login path), and it is idempotent (logging out an already-expired node still returns `Ok`).
  New `ts_control::logout` RPC (fresh Noise channel, 30s-bounded) + `Runtime::logout`. The logout
  request mirrors the normal registration request shape (node key, NL key, host identity) — control
  rejects a skeleton request — and only adds the past expiry. Verified live against
  `controlplane.tailscale.com` (campaign scenario `s8`).
- **`Device::wait_until_running(timeout)` + `Device::watch_state()` — typed registration outcome /
  connection-state stream.** `wait_until_running` resolves `Ok(())` once the node is registered and
  running, or returns a typed `RegistrationError` distinguishing a **permanent** failure
  (`AuthRejected` — bad/expired/unknown auth key; `KeyExpired`; `NeedsLogin` — interactive auth) from
  a **transient** one (`NetworkUnreachable`), or `Timeout`. `watch_state()` exposes a
  `watch::Receiver<DeviceState>` (`Connecting` → `Running` / `NeedsLogin` / `Expired` / `Failed`) so
  an embedder reacts to control-connection transitions push-style instead of polling. This replaces
  the consumer workaround of polling `ipv4_addr()` until a deadline and reporting a generic timeout.
  The control runner publishes transitions into a `watch` cell created in `Runtime::spawn` (so a
  hard registration failure surfaces its reason even though it stops the actor). Verified live
  (campaign scenario `s9`). *(Per-reconnect `Connecting` dips are not yet emitted — control
  reconnects transparently below this layer; the state reflects registration outcome + key expiry.)*
- **`Device::active_exit_node()` + `Status.active_exit_node` — the exit node actually engaged.** The
  route updater (the single authoritative resolver of the exit-node selector against the live peer
  set) publishes the resolved, **fail-closed** stable id; `Status`/`active_exit_node` report it. This
  differs from the configured `exit_node()` selector — it is `None` when the selector matches no
  peer or the matched peer no longer advertises a default route (egress is then dropped). Mirrors Go
  `tsnet`'s `Status.ExitNodeStatus.ID`.
- **`WhoIs` now surfaces node capabilities and the owning user.** `WhoIs.capabilities` is populated
  from the node's control-pushed `CapMap`, and `WhoIs.user` resolves the owning user's login/display
  name by joining the node's user id against the netmap's `UserProfiles` table (accumulated across
  delta updates by the peer tracker). Previously both were always empty. (Per-node `online` state
  remains a gap — the domain `Node` still does not retain the wire `online`/`last_seen` fields.)

### Changed
- **CI now runs on a self-hosted Linux/X64 runner** instead of paid GitHub-hosted minutes. A new
  idempotent `provision-self-hosted` composite action self-heals the bare-Ubuntu runner's build
  prerequisites (rustup, `lld`, `libpython3.12-dev`) so a freshly (re)created runner Just Works, and
  the `musl_static` `cross` lanes get the toolchain identity-mount they need under docker-in-docker.
  The self-hosted lanes are gated to **never run code from fork PRs** (the runner has Docker-socket
  access) and check out with `persist-credentials: false`. No effect on consumers — build/test parity
  is unchanged.
### Security
- **`russh` 0.60.3 → 0.61.2**, clearing GHSA-wwx6-x28x-8259 (a negotiated-compression "ZIP bomb"
  that bypassed the max-packet-size check → OOM/DoS). russh `0.61.1` itself does not build (its
  `p256` rc pin resolves against an incompatible `primefield` rc — upstream russh#720); `0.61.2`
  bumps the whole RustCrypto subtree to the coherent rc generation and compiles. This required moving
  the workspace's `x25519-dalek` pin `3.0.0-pre.6 → 3.0.0-rc.0` (russh 0.61.2 hard-pins
  `curve25519-dalek = 5.0.0-rc.0`, and the two release in lockstep) — a forward step on the same
  pre-release line the core WireGuard handshake already used, not a new pre-release dependency. The
  ring-only egress invariant is preserved (aws-lc-rs remains absent from the default graph; `cargo
  deny --no-default-features` passes), and the WireGuard handshake + Wycheproof x25519 vectors
  (`ts_keys`/`ts_tunnel`) pass unchanged on the new pin. `russh` remains optional / off-by-default
  (`ssh` feature only).

## [0.6.4](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.4) - 2026-06-08

### Added
- **`Device::set_exit_node(Option<ExitNodeSelector>)` — change the exit node at runtime** without
  recreating the device (the equivalent of Go `tsnet`'s `LocalClient.EditPrefs(ExitNodeID/ExitNodeIP)`).
  The selector (stable ID / tailnet IP / MagicDNS name) is the same type as `Config::exit_node`, is
  re-resolved against the live peer set, and the outbound route + inbound source filter recompute
  immediately; `None` clears the exit (fail-closed). Internally, `Env::exit_node` became a live
  `watch` cell that both the route updater and source filter read each recompute, and the peer
  tracker re-broadcasts its snapshot on a switch. Verified live (campaign scenario `s7`).

## [0.6.3](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.3) - 2026-06-07

Open-source-readiness polish ahead of the public move to `github.com/GeiserX/tailscale-rs`
(in-repo phase; the repo transfer + self-hosted CI move follow separately).

### Changed
- **Published crate renamed `tailscale` → `tailscale-rs`** (the crate `tailscale` is already taken
  on crates.io). The **library name stays `tailscale`** via `[lib] name = "tailscale"`, so
  `use tailscale::…` is unchanged for all consumers; downstream `Cargo.toml` uses
  `tailscale = { package = "tailscale-rs", … }`.
- `repository` now points at `github.com/GeiserX/tailscale-rs`; all in-repo repository references
  (CHANGELOG release links, VENDOR origin, SECURITY advisory URL, README issue tracker) repointed.
- `LICENSE` retains the upstream Tailscale BSD-3-Clause copyright and adds a fork-modifications
  copyright line (license unchanged — BSD-3, matching upstream).

### Added
- Professional README: SVG banner, status/license/MSRV/edition/fork badges, corrected install
  snippet, and a Mermaid overview.
- `release-binaries` workflow: builds the C FFI library (`libtailscalers.{a,so,dylib}` +
  `tailscale.h`) for Linux and macOS on each `v*` tag and attaches them to the GitHub Release
  (the Rust crate itself remains the tsnet-equivalent, published to crates.io separately).
- Standard OSS infra: `.github/FUNDING.yml`, `dependabot.yml` (cargo + github-actions),
  `stale.yml`, `.coderabbit.yaml`.

## [0.6.2](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.2) - 2026-06-07

Three panics surfaced by the v0.6.1 live e2e campaign against real Tailscale, all fixed and
re-verified live (the full 6-scenario campaign now passes; it was 4/6).

### Fixed
- **`PeerDb` no longer panics under concurrent/churning netmaps (tsr-gxq).** `PeerDb::upsert` had
  four `assert!(removed_index_entry == id)` checks (disco-key, fqdn, tailnet-IP v4/v6, and the
  generic node-key/stable-id/control index helper) that fired when a peer's indexed value was
  transiently reassigned across peers — killing the `PeerTracker` actor and freezing the netmap.
  They now use a guarded remove (retract only our own mapping, tolerate an absent/different one),
  matching the idiom the hostname index already used. Joining many nodes concurrently is now safe.
- **Overlay `ping` (and any raw/UDP socket op) no longer panics the netstack on a stale handle
  (tsr-02e).** A blocked `Recv`/`Send` whose socket was closed before it re-ran called smoltcp's
  `SocketSet::get_mut` on a freed handle, which panics — taking down the whole netstack actor (every
  later op then failed with `InternalChannelClosed`). A new `get_socket_mut!` checks the handle is
  live first and returns a clean "socket closed" error otherwise; the `Close` path is guarded too.
  `Device::ping` to real peers now works.
- **Registration failures are diagnosable (tsr-kqj).** Control's `RegisterResponse.Error` message
  (e.g. `"invalid key: API key does not exist"`) was discarded, leaving a bad auth key to surface as
  an opaque `Internal(Actor)`. The reason is now carried through a new `Error::Registration(String)`
  and logged at the failure point. (Surfacing it as a typed error out of `Device::new` rather than a
  later call remains a documented follow-up.)

## [0.6.1](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.6.1) - 2026-06-07

### Added
- **Extensive live-tailnet e2e campaign** (`tests/tailnet_e2e_campaign.rs`): a gated, CI-safe test
  binary with six independent scenarios against real Tailscale — concurrent multi-node join,
  overlay ICMP ping to real peers, deep MagicDNS resolution, ephemeral re-join churn, overlay TCP
  connect, and an IPv4-only config permutation. Skips cleanly unless `TS_RS_TEST_NET=1` +
  `TS_RS_TEST_AUTHKEY` are set.

A run against a live tailnet validated registration, CGNAT addressing, MagicDNS (self + 24/24
peers), ephemeral churn, and overlay TCP to real peers — and surfaced two pre-existing panics now
tracked as bugs: a `PeerDb::upsert` disco-key index assertion under concurrent/churning netmaps,
and an overlay-`ping` netstack panic on a stale raw-socket handle.

Minor-version bump marking the open-source-readiness milestone: a session of crypto-interop
proofs, an `unsafe` audit, a whole-codebase review, and now an FFI panic boundary leave the fork
substantially hardened. No breaking API changes, but the safety posture is materially stronger.

### Added
- **Panic boundary across the entire C FFI (tsr-vmy).** A Rust panic unwinding across an
  `extern "C"` frame is undefined behavior; previously a malformed-packet panic in the datapath
  could corrupt the host (Go/C) process silently. All ~41 `extern "C"` entry points now run inside
  a `ffi_guard` that catches any unwind at the boundary and returns the type's documented failure
  sentinel (negative `c_int`, `NULL`, `None`, or an `AF_UNSPEC` `sockaddr`), logging the panic via
  `tracing`. Implemented with `catch_unwind` (not `panic = "abort"`) so the crate stays an
  embeddable `staticlib`/`cdylib`.
- **Behavioral test for the SSH privilege-drop ordering (tsr-h45).** The sacred
  supplementary-groups → setgid → setuid-last sequence is extracted into a pure `priv_drop_plan`
  function (the post-fork closure just executes the plan), with unit tests asserting uid-is-last
  and the Apple/Linux step difference — so a reordering can no longer ship undetected.

### Fixed
- **Mutex-poisoning hazard on the WireGuard nonce path** (`ts_tunnel`): the per-session nonce lock
  now recovers a poisoned guard instead of propagating the panic, so one transient panic can't
  permanently brick a session's encrypt path (and can't escalate to FFI UB).
- **Flaky taildrop tests** (`ts_runtime`): the test temp-dir helper now uses an atomic counter, not
  a coarse timestamp, so concurrent tests no longer collide on a shared directory.

## [0.5.63](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.63) - 2026-06-07

Whole-codebase health review + fixes (open-source readiness). A multi-perspective audit
(architecture, security, complexity, dead-code, error-handling, test-health, consistency, docs,
CI/deps) found the core paths sound; this release lands the polish.

- **`cargo doc --workspace` is green again.** 61 broken/`private`-target intra-doc-link errors
  across `ts_magicsock`, `ts_control`, `ts_runtime`, `ts_ffi`, `ts_dns_wire`, `ts_tka`, and the root
  crate were fixed (resolved to the real item or de-linked to code spans). These had accumulated
  undetected because the `cargo doc` CI lane is upstream-owner-gated and never ran on the fork — the
  gate will pass the moment docs are built.
- **Dependency advisory cleared:** `russh` bumped `0.60` → `0.60.3`, clearing RUSTSEC-2026-0153 /
  -0154 (pre-auth allocation DoS). Still confined to the off-by-default `ssh` feature; `aws-lc-rs`
  stays off the default graph.
- **Consistency:** `ts_tka`'s `TkaError` now derives `thiserror::Error` like the other fork-own
  crypto crates (messages byte-identical); added `# Errors` rustdoc where missing.
- **Complexity:** the TUN uplink datapath (`ts_runtime` `tun_actor`) is extracted from an ~80-line
  inline nested closure into a named `up_pump` async fn — same behavior, now readable/testable.
- **Docs/metadata:** fixed stale upstream references (issue-tracker, release-tag links, README
  badges), closed the `docs/CRYPTOGRAPHY.md` §9 numbering gap, switched `SECURITY.md` disclosure to
  GitHub private advisories, and set `rust-version` to the CI-verified `1.94.1` (was an untested
  `1.91.0` claim). Removed a dead `MPL-2.0` allowance from `deny.toml`.

## [0.5.62](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.62) - 2026-06-07

`unsafe` audit + minimization (tsr-5fu) — open-source readiness. Every `unsafe` block was reviewed
for whether it is actually needed, whether a safe alternative exists (even if it means rewriting),
and whether the irreducible remainder is minimal and justified. Net result: the avoidable `unsafe`
is gone, three more crates are now statically `unsafe`-free, and a latent bug was fixed.

- **Two hand-written `unsafe` marker impls eliminated via safe idioms.** `TcpStream`'s
  `unsafe impl Sync` is replaced by adding `+ Sync` to its boxed-future type alias, so `Sync`
  now **auto-derives** (compiler-enforced — the futures only capture `Sync` data). `ChannelServer`'s
  `unsafe impl Send for PhantomSend<H>` becomes the safe `PhantomData<fn() -> H>` idiom (the same
  covariant variance, unconditionally `Send`/`Sync`, no `unsafe`).
- **Two misused-`unsafe` APIs de-`unsafe`d.** `ts_disco_protocol`'s `from_bytes_unchecked[_mut]`
  (whose bodies were already safe validating zerocopy calls — `unsafe` was flagging a *semantic*
  footgun, not a memory-safety contract) are renamed to `from_bytes_unvalidated[_mut]` and made
  safe. A test-only hand-rolled `Waker` (`ts_http_util`) is replaced by stable `Waker::noop()`.
- **Bug fix:** `ts_ffi`'s `ts_sockaddr_set_port` read the `sockaddr` union field *by value* and wrote
  the port to the discarded temporary — so the port was never stored. It now writes through the
  union place.
- **`#![deny(unsafe_code)]` added** to `ts_disco_protocol`, `ts_http_util`, and
  `ts_netstack_smoltcp_socket` (now 9 workspace crates forbid/deny `unsafe`).
- **Irreducible `unsafe` documented, not removed:** `ts_packet`'s `BufMut` impl (`bytes::BufMut` is
  an `unsafe trait`, so `unsafe impl` is mandatory), the SSH `pre_exec` privilege-drop, edition-2024
  `env::set_var` in tests, the inherited perf-critical `ts_bart` IP-octet cast, and the `ts_ffi` C
  boundary all carry `// SAFETY:` justifications. `ts_ffi/README.md` gains a reader-facing note
  explaining why the FFI layer concentrates the workspace's `unsafe`.

## [0.5.61](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.61) - 2026-06-07

Adversarial primitive test vectors (tsr-46h, follow-up to tsr-19k). Where tsr-19k proved
byte-for-byte **wire interop** with Go, this proves the underlying **primitive crates** survive
Google's Project Wycheproof adversarial battery (malleability, low-order points, non-canonical
encodings, forged tags). Sourced from the `wycheproof` crate v0.6.0 — **ring-clean** (serde /
serde_json / data-encoding only; no aws-lc/openssl/ring), so the ring-only invariant holds.

- **ChaCha20Poly1305** (`chacha20poly1305` v0.10.1, WireGuard transport AEAD): 316 of the
  96-bit-nonce vectors — Valid ciphertext+tag must match and round-trip, Invalid must fail to
  decrypt. The 9 non-96-bit-nonce groups are skipped (XChaCha API this fork does not use).
- **X25519** (`x25519-dalek` v3.0.0-pre.6, WireGuard/Noise DH): all 518 vectors (265 Valid + 253
  Acceptable adversarial), computed shared secret matches Wycheproof's expected bytes — confirms
  dalek's RFC 7748 non-contributory behavior on low-order/non-canonical/twist/zero inputs.
- **Ed25519 standard verify** (`ed25519-dalek` v2.2.0, TKA rotation-wrap sig): all 150 vectors
  (88 Valid + 62 Invalid) — Valid verify, Invalid rejected, zero exceptions. The ZIP-215
  (`ed25519-zebra`) verifier is intentionally out of scope (Wycheproof assumes standard
  verification; the cofactored verifier is covered by the speccheck dual-verifier KAT).
- **HKDF-SHA256 deliberately excluded**: this fork's HKDF is over BLAKE2s, never SHA-256, so the
  `hkdf_sha256` Wycheproof set does not apply. Documented in
  [`tests/vectors/VENDOR.md`](tests/vectors/VENDOR.md) and [`docs/CRYPTOGRAPHY.md`](docs/CRYPTOGRAPHY.md) §8b.

## [0.5.60](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.60) - 2026-06-07

Cross-implementation interop proofs from the crypto audit (tsr-19k). The hand-rolled crypto was
previously validated only by self-consistent round-trips, which cannot catch a wire-incompatibility
with Go Tailscale. This release pins **Go-sourced known-answer vectors** over every hand-rolled
surface; a divergence fails closed (denied auth / failed handshake / consensus split) but still
breaks real interop, so these are the silent-wire-incompatibility guard.

- **Control-plane big-endian-nonce AEAD KAT** (`ts_control_noise`): the `ChaCha20Poly1305BigEndian`
  fork now has a byte-for-byte KAT against Go `golang.org/x/crypto/chacha20poly1305`, including a
  high counter that exercises the full `to_be_bytes` width — proving the 4-character endianness edit
  matches Go's `binary.BigEndian.PutUint64`.
- **WireGuard transport + handshake KATs** (`ts_tunnel`): a little-endian transport-nonce KAT vs Go
  ciphertexts, plus a fixed-ephemeral `Noise_IKpsk2` handshake transcript whose derived send/recv
  transport keys match an independent Go reimplementation of wireguard-go's construction
  byte-for-byte.
- **Key-confirmation conformance** (`ts_tunnel`): a test pins the Dowling–Paterson (IACR 2018/080,
  Thm 1) property — the responder stays **provisional** after `ResponderHello` and is promoted to
  live **only** after the first AEAD-verifying inbound transport packet, never on handshake
  completion alone.
- **TKA CBOR / SigHash golden + dual-verifier cross-bind** (`ts_tka`): the `NodeKeySignature`
  CTAP2-CBOR encoding and `BLAKE2s-256` SigHash now byte-match the **real `tailscale.com/tka`
  v1.100.0** package for Direct / Credential / Rotation kinds, and the Ed25519 dual-verifier
  accept/reject matrix is cross-bound to Go `crypto/ed25519` + `ed25519consensus` verdicts on the
  12 `ed25519-speccheck` vectors.
- **Vectors are committed** under [`tests/vectors/`](tests/vectors/) with the Go generators in
  `tests/vectors/gen/` and full provenance (toolchain + module versions + regen commands) in
  [`tests/vectors/VENDOR.md`](tests/vectors/VENDOR.md). Documented in
  [`docs/CRYPTOGRAPHY.md`](docs/CRYPTOGRAPHY.md) §8a.

## [0.5.59](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.59) - 2026-06-07

Crypto-hardening from the audit beads (tsr-9nu, tsr-quk):

- **Private keys no longer leak via `Debug`** (was: `Debug` forwarded to `Display`, printing the
  full secret hex — a log-leak risk). All private-key newtypes (`Machine`/`Node`/`Disco`/
  `NetworkLock`) and their keypairs now render `<Type>(<redacted>)`; public keys still show
  `prefix:hex`. Regression tests added (`ts_keys` `debug_redaction_tests`). The raw bytes remain
  reachable only via the explicit `to_bytes()`/`Display`/serde paths.
- **Tailnet Lock Ed25519 verifiers proven correct** against the `ed25519-speccheck` adversarial
  vectors: a new KAT pins the accept/reject matrix of both verifiers (`verify_ed25519_std` /
  `verify_ed25519_zip215`), hard-asserts that the standard verifier **rejects `S ≥ L` malleability
  signatures**, and demonstrates the cofactored-vs-cofactorless **disagreement** (ZIP-215 accepts,
  standard rejects the same triple) — confirming the dual-verifier split is intentional, not
  accidental. `ed25519-zebra` is documented as MUST-stay ≥ 2.x (1.x is pre-ZIP-215 and would split
  consensus with Go).
- **CBOR canonicalization correctness**: corrected the `ts_tka` CTAP2 key-ordering doc-comment
  (fxamacker `SortCTAP2` is bytewise-lexicographic, not length-first; coincides with numeric order
  for TKA's uint-only keys) and added a duplicate-key `debug_assert` guard to the `IntMap` encoder.
- **Doc fix**: the DERP `Nonce` doc-comment named the wrong cipher (was "ChaCha20Poly1305"; it is
  NaCl `SalsaBox` / XSalsa20-Poly1305).

Deferred (documented in the beads): key-material zeroization is blocked by the `Copy` + `zerocopy`
design of the key newtypes — tracked in tsr-9nu with a recommended posture; interop cross-vectors
vs Go and the key-confirmation conformance test remain in tsr-19k.

## [0.5.58](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.58) - 2026-06-07

Fixes from a whole-codebase health audit:

- **Fix (exit-node SSRF guard gap).** `ts_forwarder`'s `exit_dst_is_forbidden` now also rejects
  CGNAT/shared `100.64.0.0/10` (the Tailscale range itself — closing a path where a peer could
  drive an exit CONNECT at another tailnet node via the residential proxy), broadcast
  `255.255.255.255`, and `0.0.0.0/8`.
- **Fix (CI phantom-runner spam).** The `python` and `elixir` workflows' self-hosted-runner jobs
  are now gated `if: github.repository_owner == 'tailscale'` (mirroring the `rust` workflow), so
  they no longer queue for hours and auto-cancel on every push to the fork.
- **Hardening (at-rest key hygiene).** The persisted ACME account-key buffer is wrapped in
  `Zeroizing` so it is wiped on drop (on-wire JSON unchanged). At-rest protection of the state
  file remains the embedding application's responsibility (documented).
- **Robustness.** `dataplane` peer-upsert no longer `unwrap()`s on a maintained invariant (logs +
  skips instead of panicking the whole update); `multiderp` degrades a single DERP region on a
  transient actor send error instead of aborting setup; exit-node DoH delegation failures are
  logged at `warn` (were `debug`, hiding broken recursive DNS from operators).
- **Tests (crypto known-answer / regression vectors).** Added the first tests for the TS2021
  big-endian ChaCha20Poly1305 AEAD (round-trip, tamper-rejection, a big-endianness assertion that
  catches a nonce-order revert, and a frozen self-vector); a frozen CTAP2-CBOR vector for
  `ts_tka` (catches canonical-CBOR/digest drift that would break wire-compat with Go); and offline
  unit coverage of the ACME directory/nonce/error-path helpers. No crypto defect was found.
- **Docs/consistency.** Added module docs to four previously doc-less modules; documented the
  `ssh`-feature advisory scope; corrected the README install-version example (`0.3`→`0.5`) and the
  `SECURITY.md` vulnerability-reporting contact.

## [0.5.57](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.57) - 2026-06-07

Fixes from a multi-perspective review of the v0.5.56 wave:

- **Fix (Serve `Path` → `Proxy` dropped the client's first request).** `serve_path` reads the HTTP
  request head to pick a path prefix, then proxied the stream onward — but the already-consumed
  head bytes were never replayed to the backend, so the backend saw a request with its request
  line + headers missing. The consumed head is now replayed before the bidirectional splice
  (`proxy_to_backend_with_prefix`); the direct (non-`Path`) `Proxy` path is unchanged.
- **Fix (recursive MagicDNS in TUN head-of-line blocking).** A `Decision::Forward` was awaited
  inline in the TUN uplink pump, so one slow/hung upstream DNS query stalled *all* TUN traffic for
  up to the 5 s timeout. Forwards now run on a bounded `JoinSet` (≤256 in flight) like the netstack
  resolver loop; the synchronous fast paths stay inline. IPv4-only egress + NXDOMAIN fail-closed
  fallback preserved.
- **Fix (Serve `Redirect` header injection).** The redirect `Location` target is now rejected at
  validation time if it contains CR/LF, closing an HTTP response-splitting vector.
- **Fix (Tailnet Lock revocation on re-sync).** A `Full` netmap re-sync now evicts a
  previously-admitted peer whose signature is no longer authorized under an active TKA `Authority`
  (the retain set is filtered through the gate); the no-authority path is unchanged.
- **Tests.** First unit tests for `ts_http_util` (`origin_form_target` incl. an
  is-never-absolute-form regression guard for the Let's-Encrypt bug fixed in 0.5.52, `host_header`
  port handling, default User-Agent); Serve dispatch byte-emission + oversized/malformed-head +
  end-to-end `Path` routing; TKA enforcement driven through the real `PeerUpdate::Full`/`Delta`
  handlers (handler refactored to a single shared `apply_peer_update` so tests exercise the real
  path).
- **Cleanups.** Deduplicated `find_header_end` onto the shared helper; made the `MAX_HTTP_HEAD`
  bound exact; documented the `ssh`-graph advisory scope in `deny.toml`; refreshed a stale comment
  in the Pebble test script.

## [0.5.56](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.56) - 2026-06-07

Hardening + feature wave (security gaps + buildable parity gaps from a feature-surface audit):

- **Tailnet Lock (TKA) peer-key enforcement, wired (partial).** The per-peer node-key signature
  (`tailcfg.Node.KeySignature`) is now threaded through the domain `Node` instead of being dropped
  in wire→domain conversion, and a fail-closed authorization gate is wired at the peer-trust
  chokepoint (`ts_runtime` peer tracker): when a TKA `Authority` is present, peers whose node key
  isn't signed by a trusted key — or that present no signature — are refused (not added to the peer
  DB). Four unit tests cover active/inactive/unsigned/bad-signature/authorized cases.
  **Status:** enforcement is currently inert because the `/machine/tka/sync/*` RPC + AUM-chain
  replayer that supply the trusted-key `Authority` are deferred — so do not yet rely on Tailnet
  Lock for control-plane-compromise protection. See `SECURITY.md`.
- **Supply-chain CI gate.** `cargo deny` now runs on every push in the GitHub-hosted `hosted_test`
  lane against the ring-only runtime graph (`--no-default-features --exclude-dev check all`), with
  an explicit `aws-lc-rs`/`aws-lc-sys` ban in `deny.toml`, machine-enforcing the ring-only /
  musl-clean invariant (previously only in the upstream-gated job that never runs on this fork).
- **Tailscale Serve `Path` and `Redirect` handlers.** `ServeTarget` gains a `Path` (HTTP
  path-prefix mux, longest-prefix wins) and `Redirect` (configurable 3xx + `Location`) variant,
  with hand-rolled HTTP request-head parsing on the TLS-terminated stream (no axum/hyper),
  fail-closed on unmatched paths / backend failures.
- **Recursive MagicDNS in TUN mode.** TUN-mode `Decision::Forward` no longer dead-ends at NXDOMAIN:
  it now forwards over the forwarder netstack's overlay channel (UDP or exit-node DoH), reusing the
  existing resolver path and preserving the IPv4-only egress filter.
- **`SECURITY.md`** added: unaudited-crypto disclaimer, TKA-enforcement status, peerAPI
  capability-gap note, at-rest-key-handling note, anti-leak posture, vulnerability-reporting
  contact, and a not-affiliated-with-Tailscale-Inc. notice. README + parity roadmap updated; the
  project now tracks the (active) upstream `tailscale/tailscale-rs`.

Deferred (documented in `docs/PARITY_ROADMAP.md`): TKA AUM-sync RPC + live `Authority`, DERP mesh
server, TKA signing, UPnP/PCP/PMP portmapper, app-connector, 4via6; and the BLOCKED-by-external
set (Funnel public relay, ACME/set-dns on a self-hosted control plane, OIDC/SSO, network flow logs, Taildrop relay,
node sharing).

## [0.5.55](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.55) - 2026-06-06

**Fix the aarch64 `musl_static` `GLIBC_2.XX not found` failure (isolate the CI target cache per
lane).** The shared `setup-rust` action keys its `target/` cache on `builder-triple`
(`x86_64-unknown-linux-gnu` for both musl matrix entries) + `Cargo.lock` only — not on the cross
target — so both musl jobs and `hosted_test` restored one shared cache. `cross` runs each target
in its own container image (different glibc); a build-script binary (e.g. `libc`'s) compiled for
one image and restored into another fails with `GLIBC_2.XX not found`, because cargo does not
invalidate build-script fingerprints across targets (cross-rs FAQ "Glibc Version Error"). Each
GitHub-hosted lane now passes a distinct `cache-key` (`hosted-test`,
`musl-<target-triple>`), keeping the cache fully (no per-run loss, no extra runner cost) while
preventing the cross-container artifact collision. `x86_64` musl and `hosted_test` were already
green; this fixes the remaining `aarch64` musl lane.

## [0.5.54](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.54) - 2026-06-06

**Give the `musl_static` lane disk headroom.** It started failing with `ENOSPC`: the `cross`
docker images plus build artifacts overflow the hosted runner's ~14 GB free disk. Added the same
hand-rolled `Free disk space` step the `hosted_test` lane already uses (remove unused
preinstalled SDKs + prune docker images) so both GitHub-hosted lanes have room to build.

## [0.5.53](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.53) - 2026-06-06

**Stop the perpetually-queued CI jobs (notification spam).** The inherited `build_test` matrix,
`arch_independent`, and `publish` jobs target self-hosted runner labels (and a crates.io publish)
that only exist in the upstream `tailscale` org; on this fork they queued forever and never
reported, spamming the Actions tab. They are now gated `if: github.repository_owner ==
'tailscale'` so they skip cleanly off-upstream, leaving only the two GitHub-hosted lanes that
actually run here (`hosted_test` + `musl_static`). The four sibling workflows that can never run
on the fork (`c`, `elixir`, `nix`, `python`) were disabled at the Actions level.

## [0.5.52](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.52) - 2026-06-06

**Fix three RFC-compliance bugs in the shared HTTP client (`ts_http_util`), surfaced by a new
live-CA ACME integration test.** None were visible at compile time, and all three were
production-DOA for the `acme` feature against Let's Encrypt (real Tailscale's control plane is
lenient and runs on the default port, so they did not affect the tailnet path):

1. **Absolute-form request target.** `ClientExt::{get,post}` sent the request line in absolute
   form (`POST https://host/path HTTP/1.1`) instead of RFC 7230 §5.3.1 origin-form
   (`POST /path HTTP/1.1`); these clients dial the origin directly, never a forward proxy. A
   compliant ACME server compares the JWS `url` against `scheme + Host + request-target`, so the
   absolute-form target doubled the URL and every signed POST was rejected.
2. **Missing `User-Agent`.** RFC 8555 §6.1 requires one; Boulder/Let's Encrypt and Pebble ≥ 2.10
   reject requests without it. A default `tailscale-rs/<version>` UA is now sent.
3. **`host_header` dropped the non-default port.** Servers that reconstruct their own absolute
   URLs from the `Host` header (e.g. an ACME directory's `newNonce`/`newAccount` endpoints) were
   handed `localhost` instead of `localhost:14000` and advertised unreachable `:443` URLs. The
   port is now included whenever the URL carries a non-default one.

**Validation harnesses added (all gated, no-op in CI without their env):**
- `ts_control/tests/acme_pebble.rs` (`acme` feature + `TS_RS_TEST_PEBBLE`) — drives the full
  RFC 8555 DNS-01 flow against a real [Pebble](https://github.com/letsencrypt/pebble) CA via
  `scripts/pebble-up.sh`/`pebble-down.sh` (native Go, no Docker) and asserts a real issued chain.
- `ts_forwarder/tests/antileak_runtime.rs` — runtime proof of the fail-closed anti-leak
  invariant: `DirectDialer` structurally refuses exit egress, `ProxyExitDialer` fails closed on a
  dead proxy with no direct fallback, the SSRF guard rejects loopback/metadata/private/IPv6, and
  proxy UDP egress is refused. Complements the static `checks` firewall with actual dialer
  behavior.
- `tests/tailnet_live.rs` (`TS_RS_TEST_NET` + `TS_RS_TEST_AUTHKEY`) — joins a real Tailscale
  tailnet end-to-end (registration, CGNAT IP assignment, peer/netmap read, MagicDNS resolve),
  proving the pure-Rust fork interoperates with `controlplane.tailscale.com`.

## [0.5.51](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.51) - 2026-06-06

**Harden the `hosted_test` CI lane** (from a multi-perspective review of v0.5.47–0.5.50): add a
workflow-level `concurrency` group so rapid pushes to the same ref collapse, with
`cancel-in-progress` gated OFF for tag refs so an in-flight `publish` run is never cancelled
mid-release; add `timeout-minutes: 60` so a hung `cargo` step can't burn the 6h GitHub-hosted
default; and skip the lane on tag pushes (`if: !startsWith(github.ref, 'refs/tags/')`) since it
verifies code and `publish` deliberately does not depend on it, so re-running it on every release
tag gates nothing.

## [0.5.50](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.50) - 2026-06-06

**Give the `hosted_test` lane enough disk to build.** With both clippy steps green, the
`ubuntu-latest` runner died with `ENOSPC` during `cargo build --all-targets`: this ~45-crate
workspace's clippy + build + test artifacts overflow the hosted runner's ~14 GB free disk. Added
a `Free disk space` step that removes the unused preinstalled SDKs (dotnet, Android, GHC, CodeQL,
boost, the agent toolcache) and prunes Docker images — hand-rolled, no third-party action, to
keep the OSS supply chain minimal — and set `CARGO_INCREMENTAL=0` to roughly halve `target/`.

## [0.5.49](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.49) - 2026-06-06

**Fix a Linux-only clippy lint the new `hosted_test` lane exposed.** `ts_host_net/src/linux.rs`
is `#[cfg(target_os = "linux")]`, so it never compiled under local macOS clippy — the
`ubuntu-latest` lane is the first thing to lint it. Collapsed a nested `if let Some(..) { if let
Err(..) }` into a single let-chain to satisfy `clippy::collapsible_if`. Verified the only two
crates carrying Linux-gated code (`ts_host_net`, `ts_netstack_smoltcp`) are clippy-clean for the
`aarch64-unknown-linux-musl` target.

## [0.5.48](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.48) - 2026-06-06

**Fix the `hosted_test` lane added in 0.5.47.** The shared `setup-rust` composite action bakes
the `components` input into an `actions/cache` key, and cache keys reject commas — so passing
`components: clippy,rustfmt` failed key validation in the `Setup rust` step before any
verification ran. Pass `components: ""` (as `musl_static` does) and install clippy + rustfmt in a
dedicated `rustup component add` step after the toolchain override is set.

## [0.5.47](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.47) - 2026-06-06

**CI now has a real green signal.** The inherited upstream workflow matrix targets self-hosted
runner labels (`linux-x86_64-16cpu`, `linux-arm64-16cpu`, `macos-26`, …) that do not exist on
this fork, so every `rust`-workflow job queued forever and never reported. Added a `hosted_test`
job that runs on GitHub-hosted `ubuntu-latest` and executes the same core verification (fmt,
clippy `-D warnings` for lib + other targets, `build --all-targets`, `test`, and the `checks`
anti-leak firewall) with default features (ring-only; no `ssh`/`acme`/`tun`). This is the only
lane in the `rust` workflow that actually executes; `musl_static` already covered the musl path.

Fixed three latent clippy lints that only surface under the full `--workspace --bins --tests`
pass the new lane runs (per-crate checks had missed them): a doc-list overindent in
`checks/src/ipv4_only_host_net.rs`, a `field_reassign_with_default` in a `ts_keys` test, and two
`let-underscore-drop`s in a `ts_host_net` test (now bound and asserted on).

## [0.5.46](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.46) - 2026-06-06

**Client-side Funnel ingress** (roadmap `tsr-am9.11`): `Device::listen_funnel` now returns a
**working** ingress listener — the final tsnet-parity item. Investigation corrected the model:
Funnel ingress is **not** a DERP-layer feature. Tailscale's ingress relay is a tailnet *peer* that
**POSTs to the node's peerAPI `/v0/ingress`** and the node HTTP-hijacks the connection — so the
node side is a peerAPI route, fully buildable. (The public DNS + the relay itself remain
Tailscale-operated infrastructure: this works against real Tailscale SaaS with a Funnel-enabled ACL;
a self-hosted control plane provides no relay, documented in `MISSING_FUNNEL_RELAY`.)

- New peerAPI `POST /v0/ingress` route (`ts_runtime::peerapi`): fail-closed netmap-membership gate
  (a non-member ingress POST is rejected `403`; the stricter relay-specific cap is a documented
  follow-up, same posture as Taildrop), parses `Tailscale-Ingress-Target`/`-Src`, replies
  `HTTP/1.1 101 Switching Protocols` to hijack the connection into a raw bidi stream, and hands it
  to the funnel manager. No active funnel listener ⇒ `404` (never hijack what won't be served).
- New `FunnelManager` (`ts_runtime::funnel`, mirrors the Serve runtime): TLS-terminates each hijacked
  stream with the node's `*.ts.net` cert (the ACME-issued DNS-01 cert matches the Funnel hostname —
  no TLS-ALPN-01 needed) and yields `FunnelAccepted { target, src, stream }` over a
  `FunnelAcceptedReceiver`.
- **API change**: `Device::listen_funnel` now returns `FunnelAcceptedReceiver` (was `TlsAcceptor`) —
  the working hand-back shape. The `funnel_access` (NodeCanFunnel + CheckFunnelPort) and cert gates
  stay fail-closed. While a funnel listener is active the node advertises `HostInfo.IngressEnabled`
  (new `MapRequestBuilder::ingress_enabled`) so control routes Funnel traffic to it.
- **Anti-leak**: ingress arrives on the overlay peerAPI listener and is TLS-terminated on the
  overlay — never a host socket, never routed through `ts_forwarder`; no plaintext/self-signed
  fallback. The Python/Elixir `listen_funnel` bindings were updated for the new return type.

## [0.5.45](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.45) - 2026-06-06

**VIP-service advertise side** (roadmap `tsr-am9.9`): a node can now tell control it hosts a
`svc:<name>` VIP service, completing Tailscale Services (the consume side — binding a control-assigned
VIP — already shipped). Mirrors Go's `Hostinfo.ServicesHash` + c2n `GET /vip-services` mechanism (not
an inline `Hostinfo.Services` entry — that struct can't carry a `svc:` name).

- New `Config::advertise_services: Vec<String>` (the `svc:<dns-label>` names this node hosts;
  validated with `validate_service_name`, invalid names dropped fail-closed). Threaded root →
  `ts_control::Config` like `requested_tags`.
- `ts_control::services_hash(...)` computes Go's `vipServiceHash`: the sorted `VIPService` list
  serialized to canonical JSON, SHA-256'd (via **ring** — the same provider the rest of the TLS
  stack uses, now an unconditional `ts_control` dep; **no aws-lc-rs / openssl**, confirmed absent
  from the default *and* `acme` graphs), hex-encoded; `""` when empty. It's set as
  `Hostinfo.ServicesHash` on both the register and every map request via a new
  `MapRequestBuilder::services_hash` setter.
- The existing inbound c2n dispatcher (`ping.rs`, previously only `/echo`) gains a `GET /vip-services`
  arm returning `C2NVIPServicesResponse { VIPServices, ServicesHash }` (new serde types;
  `VipService`/`ProtoPortRange`/`ServiceName` gained `Serialize`). Control fetches the full list on a
  hash change, validates the node may host it (ACL), and returns the VIP via the existing
  `service-host` capability the consume side already reads.
- Empty `advertise_services` ⇒ hash `""` ⇒ the wire field is omitted ⇒ behavior unchanged. The
  consume side (`service.rs` / `node.rs`) is untouched.

## [0.5.44](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.44) - 2026-06-06

**TUN-mode MagicDNS** (roadmap `tsr-am9.7`): TUN-transport nodes now get MagicDNS, closing the gap
where their host DNS was inert (`nameservers: vec![]`). Mirrors Go's model — an in-process packet
intercept, not a host socket.

- The TUN packet pump now intercepts outbound UDP queries to `100.100.100.100:53`, answers them
  in-process via the **same** `decide()` MagicDNS responder the netstack path uses (no second
  resolver), and writes the reply back into the TUN (parsed/rebuilt with `etherparse`, checksums
  recomputed). Non-matching packets pass through to the overlay unchanged.
- `host_dns_from_dns_config` now programs the host resolver with `nameservers = [100.100.100.100]`
  (when MagicDNS is enabled) via `ts_host_net::apply_dns` (macOS `scutil` / Linux `resolvectl`), and
  `host_routes_from_node` adds the `100.100.100.100/32` route so the host's queries actually enter
  the TUN. The `TunActor` builds its own `DnsView` from the control state (peers + DNS config),
  mirroring the netstack `MagicDnsActor`.
- **Fail-safe**: a `Decision::Forward` (recursive / exit-node DNS) answers NXDOMAIN in TUN mode — a
  tailnet name is answered authoritatively, a public name gets NXDOMAIN rather than hanging or
  leaking to a host resolver. Recursive/exit-node DoH forwarding in TUN mode is a documented
  follow-up (it needs an overlay `Channel` threaded into the TUN actor). The netstack-mode MagicDNS
  path is byte-identical. New `etherparse` dep is gated to the off-by-default `tun` feature.

## [0.5.43](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.43) - 2026-06-06

**Docs: correct the symmetric-NAT caveat** (`tsr-am9.10`). The crate-root README claimed
"symmetric-NAT birthday-paradox hole-punching is not yet implemented." Investigation against
`tailscale/tailscale` @ main **and** v1.30.0 found that **upstream Go has no 256-port spray** — the
"birthday-paradox spray" is a common misconception. Go's actual hard/symmetric-NAT tactic is a
**single `EndpointSTUN4LocalPort` candidate** (the reflexive IPv4 paired with the node's fixed local
port, gated on `MappingVariesByDestIP && port != 0`), which this fork already emits in
`self_endpoints` and advertises in every `CallMeMaybe`. So symmetric-NAT handling is at **parity with
Go**; the README is corrected to say so. Building an actual 256-port spray was rejected: it would
diverge from Go, be an SSRF-style host-sourced-UDP-spray (which `ts_magicsock` explicitly guards
against), and leak unbounded in-flight ping state. No behavior change.

## [0.5.42](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.42) - 2026-06-06

**Stored Serve config + accept-loop runtime** (roadmap `tsr-am9.8`): `Device::set_serve_config` /
`get_serve_config`, completing Go `tsnet`'s `Get/SetServeConfig` + serving runtime. Now that ACME
issuance landed (v0.5.38–39), serve ports terminate TLS with a real Let's Encrypt cert.

- New `ServeState { name, ports: BTreeMap<u16, ServeTarget> }` (multi-port, mirroring upstream
  `ipn.ServeConfig`'s per-port `TCP` map). `ServeTarget` gains, alongside `Accept`/`Proxy{to}`:
  `Text{body}` (Go `HTTPHandler.Text`) and `TcpForward{to}` (Go `TCPPortHandler.TCPForward`, raw
  passthrough, no TLS); the enum is now `#[non_exhaustive]`.
- `Device::set_serve_config(state)` validates, builds each TLS-terminating port's `TlsAcceptor`
  up-front via the ACME cert path (any cert failure fails the whole call **closed** — no port is
  bound, no plaintext downgrade), then binds one overlay accept loop per port and reconciles on
  re-set (full-replace, Go semantics). It returns a `ServeAcceptedReceiver` — the in-process Rust
  stand-in for `ListenTLS`'s `net.Listener` — over which `Accept`-target streams arrive.
- Per-connection dispatch: `Accept` → TLS-terminated stream handed to the receiver; `Proxy{to}` →
  TLS-terminate then `copy_bidirectional` to a local host backend; `Text{body}` → write + close;
  `TcpForward{to}` → raw overlay stream spliced to a local host backend (no TLS).
- **Anti-leak**: serve listeners bind the **overlay** netstack only; the Proxy/TcpForward backend
  dial is a local host socket to the embedder's own backend (like the loopback proxy / Go's
  reverse-proxy to `127.0.0.1`), never routed through the `ts_forwarder` egress path. Per-port
  concurrent-connection cap (256). The legacy single-port `ServeConfig` + `Device::listen_tls`
  /`listen_funnel` are unchanged.

## [0.5.41](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.41) - 2026-06-06

Hardening + coverage from a multi-reviewer audit of the v0.5.33–v0.5.40 parity sweep. No happy-path
behavior change.

- **Security (HIGH)**: stop logging private key bytes. `ts_ffi`'s key-state load logged the full
  `persisted_key_state` (node/machine/network-lock private keys) at INFO via a derived `Debug`. The
  log line now records only the file path, and the FFI `key` / `persisted_key_state` types get
  manual **redacting `Debug`** impls so a stray `{:?}` can never leak key bytes.
- **ACME robustness**: every Let's Encrypt HTTP request is now bounded by a 30s
  `ACME_HTTP_TIMEOUT` (a stalled CA connection previously hung issuance forever, defeating the
  bounded poll loop), and responses are capped at 256 KiB (`ACME_MAX_RESPONSE`) against an unbounded
  body. Added a doc note that finalize is issued once the last authz is `valid` without polling the
  order to `ready` (accepted by LE/Pebble; a future hardening for strict CAs).
- **SSH lifecycle**: `serve_ssh` now bounds concurrent connections with a 64-permit semaphore
  (defense-in-depth beside the per-connection 16-channel cap) and owns its per-connection sessions
  in a `JoinSet`, so dropping the `serve_ssh` future aborts in-flight sessions instead of leaking
  them. A signal-killed shell now reports `128 + signal` instead of a bogus `exit-status 0`.
- **Tests**: an RFC-7638-style **known-answer** JWK-thumbprint test + a `public_jwk` header
  member-order guard (catch silent ACME wire drift against Let's Encrypt); an inclusive SSH
  channel-cap boundary test (15→allow / 16→refuse); and a symmetric isolation guard on the
  bad-binding disco-ping path (a rejected ping delivers no pong / doesn't bump the accepted counter).
- **Docs**: the FFI `ts_taildrop_save_file` / `ts_capture_pcap` `dst_path` is documented as a
  trusted-embedder host path (sanitize untrusted input); the permissive IPv6 pingable-candidate
  predicate is documented as intentional (no stable `is_global`; worst case a dead candidate → DERP).

## [0.5.40](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.40) - 2026-06-06

**Docs**: refresh `docs/PARITY_ROADMAP.md` to reflect near-complete tsnet parity as of v0.5.39.
Updates the per-lane parity estimates (A ~85%, B ~85%, C ~85%, D ~90%, E ~80%, bindings ~90%),
records the v0.5.27–v0.5.39 parity push, and enumerates the remaining deferred/external items
(TUN-mode MagicDNS, Serve accept-loop runtime, Service advertise-to-control, symmetric-NAT spray,
the external Funnel relay leg, netstack sharding) with their bead IDs. No code change.

## [0.5.39](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.39) - 2026-06-06

**Route `Device::listen_tls` through the ACME-aware issuance path** (follow-up to v0.5.38). With the
`acme` feature, `Device::get_certificate` issues a real cert, but `Device::listen_tls` was still
delegating to `ts_control::listen_tls`, which only knows the non-`acme` fail-closed stub — so a
`--features acme` build still failed closed on `listen_tls`. `Device::listen_tls` now validates the
serve config, obtains the certificate via `Device::get_certificate` (the `acme`-routed path), and
assembles the acceptor with `ts_control::tls_acceptor`. Without `acme` the behavior is unchanged
(same fail-closed `CertError`); with `acme` (and a `set-dns`-capable control plane) `listen_tls` now
returns a working acceptor. `listen_funnel` remains fail-closed on `MISSING_FUNNEL_RELAY` — public
Funnel additionally requires a Tailscale-operated ingress relay that a self-hosted control plane
cannot provide.

## [0.5.38](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.38) - 2026-06-06

**Client-side ACME (Let's Encrypt) certificate issuance + `set-dns` RPC** (roadmap Tier 4 item 10 /
Tier 5 item 16 keystone): `Device::get_certificate` can now mint a *real* publicly-trusted
certificate for a node's `*.ts.net` MagicDNS name, completing the long-stubbed Lane E. Behind the
new off-by-default `acme` feature.

This is faithful to how Go `tsnet` does it — **the node is the ACME client talking directly to
Let's Encrypt**; control's only role is publishing the DNS-01 challenge TXT:

- **Hand-rolled ACME (RFC 8555) DNS-01 engine** (`ts_control::acme`): full new-account → new-order →
  authz → finalize → download flow over the existing **ring-based** `ts_http_util` HTTPS stack, with
  ES256 JWS signing via `ring`, the RFC 7638 JWK thumbprint + RFC 8555 §8.1/§8.4 key-authorization /
  TXT-value computation (unit-tested byte-exact), and a `rcgen` (ring) CSR. Deliberately **not**
  `instant-acme` — that bundles a second hyper/aws-lc-rs TLS stack; hand-rolling keeps the
  **ring-only invariant structural** (confirmed: `aws-lc-rs` absent from the `--features acme`
  graph). No second TLS stack, no `instant-acme`, no `openssl`.
- **`POST /machine/set-dns` Noise RPC** (`ts_control::tokio::set_dns` + `ts_control_serde::SetDnsRequest`):
  publishes the `_acme-challenge.<name>` TXT, mirroring the existing id-token RPC. A `SetDnsPublisher`
  bridges it to the engine's `PublishTxt` seam.
- **Wiring**: `Device::get_certificate` → `Runtime::get_certificate` → a ControlRunner message (holds
  the control URL + node keys) → `issue_certificate_via_setdns`. The ACME **account key** is
  persisted in the node key state (`PersistState::acme_account_key`, `#[serde(default)]` so existing
  key files load as `None`) to keep one Let's Encrypt account across renewals; absent, an ephemeral
  per-call account key is generated.
- **Off by default + fail-closed**: WITHOUT the `acme` feature, `Device::get_certificate` is
  byte-identical to before (`CertError::Unimplemented`, no self-signed/plaintext fallback). The
  issuance path is **SaaS-only / DOA against a self-hosted control plane**, which returns HTTP 501 for `set-dns`
  (built for full tsnet parity, like the WIF subsystem) — it works against real Let's Encrypt + a
  control plane that implements `set-dns`. When functional, it transparently unblocks
  `Device::listen_tls` and `listen_funnel`.

## [0.5.37](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.37) - 2026-06-06

**IPv6 direct-path candidates** (roadmap Tier 5, item 13): close the last gap to negotiating a direct
IPv6 underlay path when `Config::enable_ipv6` is set. The disco machinery was already v6-capable
(reflexive set, peer-candidate accept/ping, IPv6-wins best-addr tiebreak, the dual-stack `[::]:0`
underlay bind), but `self_endpoints` only ever advertised the bound socket address — which for a
dual-stack bind is the undialable unspecified `[::]`, so no usable local v6 candidate was offered
and a direct v6 path never formed.

- `MagicSock::self_endpoints` now enumerates the host's IPv6 interface addresses (via `if-addrs`,
  which pulls only `libc` — no TLS) and emits each **global-unicast** address as a `Local` candidate
  paired with the bound port, **only when `enable_ipv6` is set**. The candidates are filtered through
  the same `is_pingable_candidate` the peer-accept side uses (single source of truth — rejects `::`,
  `::1`, link-local `fe80::/10`, ULA `fc00::/7`, multicast), so what we advertise exactly matches
  what we'd accept.
- **Default unchanged**: with `enable_ipv6 = false` (the proxy / k8s deployment default) zero v6
  candidates are emitted and the path is byte-identical to before. STUN stays IPv4-only (v6 reflexive
  arrives only via peer pongs, by design).
- **Anti-leak intact**: this is the overlay underlay disco path, not the forwarder egress — the
  `ts_forwarder` IPv4-only egress is untouched and the `ipv4_only_forwarder` guard stays green.

## [0.5.36](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.36) - 2026-06-06

**Disco + STUN observability counters** (roadmap Tier 5, item 20): extend the client-metric registry
with the NAT-traversal counters that surface the operationally-critical direct-vs-DERP-relay signal.
Previously only 5 UDP-datapath counters were wired; the disco path had none.

New `magicsock_*` counters (exported via `Device::metrics()` Prometheus text):
`disco_ping_recv` / `disco_ping_recv_rejected` (passed vs. failed the disco↔node-key binding check),
`disco_pong_sent`, `disco_pong_recv` / `disco_pong_recv_solicited`,
`disco_call_me_maybe_recv` / `disco_call_me_maybe_recv_rejected` (membership-gate accept vs. drop),
`disco_ping_sent`, `disco_call_me_maybe_sealed`, `stun_recv`, and `reflexive_learned` (only on a new
reflexive address, deduped). Each is incremented at the precise disco/STUN handler site; the
binding/gating behavior is byte-identical (pure observation). 5 delta-based tests assert the
counters fire (and the rejected paths do NOT increment the accepted counters). No new dependencies;
counters are relaxed atomics off the hot-path locks.

## [0.5.35](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.35) - 2026-06-06

**Turnkey Tailscale SSH login-shell server** (roadmap Tier 5, item 17): `Device::listen_ssh` now
runs a complete SSH server on the tailnet that grants authorized connections an interactive login
shell as their policy-mapped local user, mirroring Go `tailssh`'s incubator shell path. Behind the
off-by-default, non-musl `ssh` feature.

Previously the fork had the authorization half (`authorize_ssh`, fail-closed, enforced in
`ChannelServer::auth_none`) and a generic `serve_ssh::<H>` accept loop, but the only `ChannelHandler`
was the TUI demo — an embedder had to hand-write a shell handler. This adds the missing piece.

- **`Device::listen_ssh(config, listen_addr)`** = `serve_ssh::<ChannelServer<ShellHandler>>`.
- **`ShellHandler`** (`src/ssh/shell.rs`): resolves the **policy-mapped** local user (from the single
  `auth_none` accept decision — never re-evaluated, never defaulted) against the local passwd db via
  `nix`, spawns the user's login shell (`<shell> -l`) in a PTY (`pty-process`), and pumps the PTY
  master ↔ the SSH channel; window-change sets `TIOCSWINSZ`; child exit reports `exit-status`.
- **Privilege drop** in the child `pre_exec`, in the exact order **initgroups → setgid → setuid**
  (uid last — the order is load-bearing), so the shell runs as the mapped user, never as the
  (root) daemon. **Fail-closed everywhere**: an unresolved user, a failed privilege-drop step, or a
  daemon lacking the privilege to setuid aborts the session rather than running a shell with the
  wrong/elevated identity.
- **Clean environment**: the shell gets only `HOME/USER/LOGNAME/SHELL/PATH/TERM` (env cleared first),
  so the daemon's environment (auth keys, proxy credentials) never leaks into a user shell.
- **Resource bound**: a per-connection cap of 16 concurrent channels prevents an
  authorized-but-hostile peer from fork-bombing the host with session handlers.
- The authorized `local_user` is threaded from the single `auth_none` policy decision through to the
  handler (the `ChannelHandler::new` signature gains the accept identity); the SSH `exec` request
  form is not yet surfaced (interactive login shell only).

New dependencies (`pty-process`, `nix`) are strictly under the `ssh` feature; the default
musl/ring-only egress graph is unchanged (confirmed `aws-lc-rs` absent without `ssh`).

## [0.5.34](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.34) - 2026-06-06

**Language-binding parity** (roadmap Tier 4, item 12): propagate the newer `Device` surface into all
three bindings (`ts_ffi` C ABI, `ts_python` pyo3, `ts_elixir` rustler), bringing them from ~lanes-A–E
coverage up to the full device API.

Each binding now exposes (mirroring its native idiom): `fetch_id_token`, `metrics` (Prometheus
text), `self_key_expiry_unix` / `self_key_expired`, Taildrop receive (`waiting_files`,
`delete_file`, `save_file`-to-path) + Taildrop **send** (`send_file` resolves the peer by name and
streams a local file over the overlay), `capture_pcap`-to-path + `stop_capture`, `loopback` (returns
the bound addr + proxy credential + a stop-on-drop handle), and `tka_status`.

- **C FFI** (`ts_ffi`): new `ts_fetch_id_token`, `ts_metrics`, `ts_self_key_expiry_unix`,
  `ts_self_key_expired`, `ts_tka_status`, `ts_send_file`, `ts_taildrop_{waiting_files,file_size,
  save_file,delete_file}`, `ts_capture_pcap`/`ts_stop_capture`, `ts_loopback`/`ts_loopback_stop`,
  `ts_listen_service` (+ `ts_service_mode`), and `ts_string_free` for library-allocated strings; the
  `tailscale.h` header is regenerated. `listen_funnel` is omitted from the C ABI (its
  `FunnelOptions` type would require a `ts_control` dependency the C crate deliberately avoids; Funnel
  is fail-closed regardless).
- **Python** (`ts_python`): the above as `Device` async methods plus `listen_funnel` /
  `listen_service`, and a `LoopbackHandle` pyclass whose `stop()`/`__del__` tears down the proxy.
- **Elixir** (`ts_elixir`): the above as NIFs plus `listen_funnel`/`listen_service` and a
  `rotate_node_key` on the `Keystate` struct; a `LoopbackHandleResource` is registered for teardown.

`register_fallback_tcp_handler` is intentionally not bridged into Python/Elixir (it takes a native
Rust closure with no clean cross-language callback seam). No new TLS/crypto dependencies — the
ring-only invariant is preserved; the two non-C bindings take an internal `ts_control` dependency for
`FunnelOptions` only.

## [0.5.33](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.33) - 2026-06-06

Hardening + coverage from a multi-reviewer audit of the v0.5.27–v0.5.32 safe-bucket features. No
happy-path behavior change.

- **Capture hot-path fix** (`ts_runtime::capture`): `PcapSink` no longer flushes per record — a
  per-packet `flush()` syscall on the single dataplane thread collapsed throughput under capture.
  Buffered records now flush when the writer is dropped (on `stop_capture`); a new
  `PcapSink::flush()` lets a caller flush periodically for live tailing. The doc comment, which
  wrongly claimed "periodic flush", is corrected. Byte-layout unchanged.
- **WIF blocking I/O fix** (`ts_control::wif`): the AWS web-identity token read now uses
  `tokio::fs::read_to_string` instead of the blocking `std::fs` call inside the async resolver.
- **Loopback connection cap** (`Device::loopback`): the SOCKS5 accept loop now bounds concurrent
  connections with a semaphore (256), so a local client cannot open unbounded overlay sockets
  (each pins ~512 KiB of netstack buffers); the accept loop back-pressures at the cap.
- **Regression tests added**: `RegisterRequest.OldNodeKey` wire (de)serialization (present-when-set,
  omitted-when-`None`); the dataplane capture tee actually firing with `FromLocal` on
  `process_outbound`; and the Taildrop SSRF guard composition (`is_tailscale_ip ∘ peerapi_addr`
  rejects a non-CGNAT peer address).
- **Docs**: `LoopbackHandle` now documents that it is not tied to `Device` shutdown (hold/drop it for
  the proxy's lifetime); the WIF `?baseURL=` is documented as intentionally inert on the `client_id`
  path; the `CapturePath::SynthesizedTo{Local,Peer}` variants are documented as retained for Go
  wire-parity and not yet emitted.

## [0.5.32](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.32) - 2026-06-05

**Loopback SOCKS5 proxy** (`tsr-am9.6`): `Device::loopback()`, porting the SOCKS5 half of Go
`tsnet.Server.Loopback`. Binds a host-loopback TCP listener and proxies SOCKS5 `CONNECT`s into the
tailnet, so a non-Rust host process can reach tailnet peers through the proxy.

- `Device::loopback() -> (SocketAddr, proxy_cred, LoopbackHandle)`: binds `127.0.0.1:0` (**host
  loopback only** — never an external interface), serves SOCKS5 (RFC 1928) with required
  username/password auth (RFC 1929): username `tsnet`, password = a fresh 128-bit random hex
  `proxy_cred`. Each `CONNECT` is dialed **into the overlay** (`ATYP=IPv4` → `tcp_connect`,
  `ATYP=DOMAINNAME` → in-process MagicDNS resolve → overlay dial) and spliced to the accepted
  socket. `ATYP=IPv6` is refused (the fork is IPv4-only on the tailnet); non-`CONNECT` commands are
  refused. The returned `LoopbackHandle` stops the accept loop on drop (`#[must_use]`).
- **Anti-leak**: every connection egresses over the overlay netstack — never a host socket to the
  destination — so the host's real origin IP is never used to reach the target; there is no
  direct-dial fallback. The listener is loopback-only, and name resolution uses the in-process
  netmap (never the host resolver, which would leak intent). The SOCKS5 negotiation is bounded by a
  30s timeout (a stalled local client can't park a task forever); the splice itself is unbounded
  (proxied connections are long-lived).
- The LocalAPI HTTP surface Go also serves on the loopback is intentionally **not** ported: the fork
  exposes status/whois/id-token natively on `Device`, and Go itself recommends the in-process client
  over the loopback LocalAPI — so there is no SOCKS-vs-HTTP demux, just SOCKS5.

## [0.5.31](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.31) - 2026-06-05

**Workload-identity federation (WIF) + OAuth-client auth-key bootstrap** (`tsr-am9.5`), behind the
new off-by-default `identity-federation` cargo feature. Ports Go Tailscale's `feature/oauthkey` +
`feature/identityfederation`: resolve a Tailscale auth key from OAuth-client credentials or an
ambient IdP OIDC token *before* registration.

- New `Config` fields mirroring Go `tsnet.Server`: `auth_key`, `client_id`, `client_secret`,
  `id_token`, `audience` (env fallbacks `TS_AUTH_KEY` / `TS_CLIENT_ID` / `TS_CLIENT_SECRET` /
  `TS_ID_TOKEN` / `TS_AUDIENCE`). `Device::new` resolves the effective key with Go's precedence
  (explicit arg → `config.auth_key` → OAuth/WIF exchange).
- `ts_control::wif` (feature-gated) implements the exact Go wire contract: OAuth client-credentials
  (`POST /api/v2/oauth/token`), the bespoke WIF token-exchange (`POST /api/v2/oauth/token-exchange`
  with `client_id`+`jwt`), and CreateKey (`POST /api/v2/tailnet/-/keys`), plus ambient OIDC-token
  fetch for GitHub Actions / GCP metadata / AWS web-identity-token-file. Validation matches Go
  (client_id requires exactly one of id_token/audience; each requires client_id).
- **SaaS-only** and off by default: a self-hosted control plane does not implement
  these admin-API endpoints (they are not part of the self-hosted control-plane API), mirroring Go's optional
  `feature/` blank-import gating. With the feature off, auth-key resolution is a pure pass-through
  and the config fields are inert — zero behavior change, zero new dependency.
- **Anti-leak preserved**: all calls reuse the existing ring-based `ts_http_util`/`ts_tls_util` stack
  (no new TLS/HTTP/AWS-SDK deps, cert validation intact); credentials/tokens are never logged or
  embedded in error strings; any failure is **fail-closed** (registration aborts — no silent keyless
  fallback). The id-token *issuance* side (`Device::fetch_id_token`) was already shipped earlier;
  this adds the *consumption*/bootstrap half.

The OAuth secret may carry a `?baseURL=` that redirects the exchange host, so the `client_secret` /
`auth_key` value must be treated as fully operator-trusted input (documented on the fields).

## [0.5.30](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.30) - 2026-06-05

**Node-key rotation: wire `RegisterRequest.OldNodeKey` + add the rotation primitive** (`tsr-am9.4`).
Fixes a real bug and completes the embedder-driven rotation path.

The bug: `register()` always sent `OldNodeKey = None`, so the fork's documented "re-create the
Device with a fresh node key + prior `old_node_key`" rotation silently broke key continuity — control
saw each rotation as a brand-new node. There was also no seam to supply the prior key.

- `register()` now sends `RegisterRequest.OldNodeKey` from the key state (omitted, as before, on a
  normal first registration — no behavior change for the common path).
- `PersistState` / `NodeState` carry a new `old_node_key: Option<NodePublicKey>`
  (`#[serde(default)]`, so existing on-disk key files load unchanged → `None`).
- New `PersistState::rotate_node_key()` and `Config::rotate_node_key()` mirror Go's `regen` flow:
  record the current node public key as the old key, generate a fresh node key. Re-create the
  `Device` from the rotated config to perform the rotation.

**This is deliberately NOT a background pre-expiry auto-rotator.** Research confirmed Go tsnet does
**not** auto-rotate the node key before expiry — node-key expiry is an intentional periodic
human/IdP re-authentication control, and the supported posture for unattended servers is to *disable
key expiry* (or use an auth-key / tag), not to silently rotate. Re-registration still requires a
valid auth credential. The fork matches Go: it surfaces expiry (`Device::self_key_expired` /
`self_key_expiry_unix`) and exposes the rotation primitive for the embedder to trigger; it never
silently re-registers on a timer.

Known follow-up: on a tailnet-lock (TKA) enabled tailnet, a rotation must also re-sign the node key
with the network-lock key (`RegisterRequest.NodeKeySignature`); this release covers the non-TKA path
(marked with a `TODO(TKA)`).

## [0.5.29](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.29) - 2026-06-05

**Fix: Tailnet-Lock (TKA) node key is now Ed25519, not X25519** (`tsr-am9.3`). The node-side
network-lock key (`NetworkLockPublicKey`/`NetworkLockPrivateKey`/`NetworkLockKeyPair`) was being
generated as an **X25519** key, but Go Tailscale's `key.NLPrivate`/`NLPublic` are **Ed25519**
(RFC 8032). The X25519 public key sent in `RegisterRequest.NLKey` would never have matched what a
TKA authority expects. Now fixed to standards-conformant Ed25519.

- New `create_ed25519_keypair_types!` macro in `ts_keys`, reusing the existing crypto-agnostic
  byte/Display/FromStr/serde/zerocopy machinery; only the key derivation differs — the public is
  derived via the RFC 8032 seed→public path (`ed25519-dalek`), matching Go's
  `ed25519.PrivateKey.Public()`.
- The `nlpub:`+lowercase-hex wire encoding of the 32-byte Ed25519 public is **byte-identical** to
  Go's `key.NLPublic.MarshalText` (proven by an RFC 8032 §7.1 Test-1 known-answer test through the
  fork's own `NetworkLockPrivateKey`).
- Seed entropy is sourced from `getrandom` (32 uniformly-random bytes) — deliberately **not** from
  x25519's bit-clamped `StaticSecret`, which would reduce seed entropy.
- The persisted node-state key stays 32 bytes with the same `nlpriv:`/`nlpub:` serde form, so the
  change needs **no migration** (matches Go, which was always Ed25519): a pre-fix persisted key
  simply loads as a valid Ed25519 seed and the node re-registers its corrected public on next
  connect. The X25519 key path is unchanged for Disco/Machine/Node keys (those genuinely are
  X25519).

## [0.5.28](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.28) - 2026-06-05

**Debug packet capture / `CapturePcap`** (`tsr-am9.2`): tee a pcap of every packet crossing the
dataplane to a writer, for `tcpdump`/Wireshark debugging — the fork's equivalent of Go Tailscale's
`tsnet.Server.CapturePcap` (`tstun.Wrapper.InstallCaptureHook` + `feature/capture`).

- **`Device::capture_pcap(writer)` / `Device::stop_capture()`** (root crate): install a capture hook
  that streams a pcap to any `std::io::Write`, and clear it. The 24-byte global header is written on
  start; capture is **opt-in** (off by default) and writes **only** to the caller-supplied sink —
  never to the network.
- **Byte-faithful classic-pcap framer** (`ts_runtime::capture::PcapSink`): magic `0xA1B2C3D4`, v2.4,
  snaplen 65535, **`LINKTYPE_USER0` (147)**, with Tailscale's 4-byte per-record path preamble
  (`[path:u16 LE][snat_len=0][dnat_len=0]` — this fork never does SNAT/DNAT) before each raw IP
  packet. A produced file opens in Wireshark; with Tailscale's `ts-dissector.lua` the direction/path
  of each packet decodes. Each record is flushed so a reader tailing the stream sees packets promptly.
- **Read-only dataplane tee** (`ts_dataplane`): a `CapturePath` (`FromLocal`/`FromPeer`/
  `SynthesizedTo{Local,Peer}`, on-wire codes 0–3, matching Go) + an `Option<CaptureHook>` on the
  sync `DataPlane`. Packets are tee'd at two points — outbound pre-encrypt (`FromLocal`) and inbound
  post-decrypt, pre-filter (`FromPeer`) — strictly read-only (no drop/reorder/mutate). When no
  capture is installed the datapath is byte- and performance-identical to before (a single `Option`
  check). The hook is installed/cleared at runtime via the dataplane actor, mirroring the existing
  packet-filter hot-swap.

## [0.5.27](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.27) - 2026-06-05

**Taildrop file sender** (`tsr-am9.1`): the sending half of Tailscale's peer-to-peer file transfer,
mirroring Go's wire sender. The fork already implemented the *receiver* (peerAPI `PUT /v0/put/<name>`
server + path-safe store); this adds the *client* that pushes a local file to a tailnet peer.

- **`Device::send_file(peer, name, content_length, reader)`** (root crate): push `content_length`
  bytes from any `AsyncRead` to a peer as `PUT /v0/put/<name>`. The body streams from offset 0 (the
  Range/resume GET Go uses as an optimization is deliberately omitted — a fresh full PUT is always
  correct).
- **Anti-leak**: the transfer dials **exclusively** over the overlay netstack (`channel.tcp_connect`,
  bound to this node's tailnet IPv4) — never a host socket — reusing the same discipline as the
  peerAPI DoH client (`ts_runtime::peerapi_doh`).
- **SSRF-safe by construction**: the destination is derived **only** from the peer's own node record
  via the new `Node::peerapi_addr()` (`tailnet-ipv4 : peerapi4-port`, mirroring Go
  `peerAPIBase`/`peerAPIPorts`). The caller passes a `&NodeInfo` obtained from `peer_by_name` /
  `peer_by_tailnet_ip` (a current netmap peer), not a raw address; as defense in depth the resolved
  address is additionally asserted to be a Tailscale CGNAT IP before dialing.
- **Request-smuggling-safe**: the file name is validated by the receiver's `validate_base_name`
  (rejects `/`, `\`, NUL, control chars, `..`) **and** percent-escaped with a strict whitelist encoder
  (`path_escape`, the Go `url.PathEscape` counterpart to the receiver's `percent_decode`), so CRLF /
  header injection / path traversal are structurally impossible.
- **Bounded against a hostile peer**: 10s dial timeout, 60s per-write idle timeout (caps a stalled
  `write_all` if a peer accepts the connection but never drains its window), 30s response-head read
  bounded to 8 KiB. Every non-2xx status (`403`→denied, `409`→conflict, other) returns an error — no
  failure is ever masked as success.

## [0.5.26](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.26) - 2026-06-05

Hardening + coverage from a multi-reviewer audit of v0.5.22–v0.5.25. No happy-path behavior change.

- **Security: gate the disco Pong reflexive-harvest** (`ts_magicsock`). `note_reflexive(src)` on an
  inbound Pong is now performed only when the pong is **both** (1) from a current netmap member
  (verifier checked, same as CallMeMaybe) and (2) **solicited** — it matched an outstanding ping we
  actually sent for that `(tx_id, from)`. Previously any party knowing our control-advertised disco
  pubkey could seal a pong with an arbitrary `src` and pollute our reflexive set (advertised to
  control + in CallMeMaybe, and amplified into the new `Stun4LocalPort` guess). The legitimate
  NAT-traversal path is unchanged.
- **`is_symmetric_nat` predicate extracted** (`ts_magicsock`): symmetric-NAT detection is now a
  named, documented method separate from endpoint assembly; the `reflexive` lock no longer spans the
  candidate-build loop.
- **`IdTokenError` owns its error vocabulary** (`ts_control`): a private `IdTokenInternalErrorKind`
  replaces the cross-module reuse of registration's error kind. `parse_token_response` and
  `flatten_send_err` were extracted and a **30s timeout** now bounds the id-token RPC.
- **Coverage**: added the previously-missing tests for the id-token RPC error mapping + response
  parsing (15), the kameo send-error flatten (3), `peer_relay` wire (de)serialization (3), the
  chrono-free key-expiry variants + `expiry==now` boundary + `is_peer_relay` (4), symmetric-NAT edge
  cases (local-port-skip / dedup / IPv6-ignored / non-member + unsolicited pong, 5), and a byte-exact
  Geneve reference vector (2) closing the self-roundtrip-only blind spot.

## [0.5.25](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.25) - 2026-06-05

**Symmetric-NAT traversal: hard-NAT local-port candidate** (`tsr-bs7`): improve direct-connect
success behind symmetric (endpoint-dependent-mapping) NATs, mirroring **current** Go Tailscale.

- magicsock now detects a symmetric NAT when the one bound socket is observed at **two or more
  distinct reflexive IPv4 `addr:port`s** (endpoint-dependent mapping — exactly Go's
  `MappingVariesByDestIP` determination from multi-STUN-server observations), or when set explicitly
  via `MagicSock::set_symmetric_nat` (e.g. from control's `NetInfo`).
- When symmetric NAT is detected, `self_endpoints()` advertises an extra hard-NAT candidate pairing
  a reflexive IPv4 with the node's **local** bound port (`SelfEndpointType::Stun4LocalPort` →
  control `EndpointType::Stun4LocalPort`), mirroring Go's `EndpointSTUN4LocalPort`: if the router
  has a static port-mapping to the fixed local port, this `(reflexive_ip, local_port)` may be
  reachable where the per-destination reflexive port is not. It rides the existing
  Pong→`bestAddr` path-selection with no special handling.

**Scope note:** the classic *birthday-paradox port-spray* this bead was named for **no longer exists
in mainline Tailscale** — it was removed in favor of this single static-port-mapping guess + DERP
fallback. Porting the spray would reimplement dead upstream code, so this release matches what Go
actually does today; behind a hard NAT with no static mapping, a flow still falls back to DERP (as
in upstream).

## [0.5.24](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.24) - 2026-06-05

**Peer-relay awareness** (`tsr-77q-d`): make the fork wire-aware of Tailscale's peer-relay feature
(relaying traffic through a peer's UDP relay server, Geneve-encapsulated). This is the bounded,
client-aware slice; the **active relay data path is intentionally deferred** (see below).

- **Geneve codec** (`ts_packet::geneve`, re-exported as `tailscale::geneve`): parse/encode the
  RFC 8926 fixed Geneve header Tailscale uses for relayed disco + WireGuard frames (the C bit,
  protocol type `0x7A11`/`0x7A12`, 24-bit VNI). Rejects non-zero version / variable options so a
  foreign Geneve packet isn't mis-decoded.
- **`Hostinfo.PeerRelay`** is parsed into `ts_control::Node::peer_relay` with an
  `is_peer_relay()` accessor, so a relay-capable peer can be recognized. (The fork is a relay
  *client* only and never advertises itself as a relay server.)

**Deferred:** actually traversing a relay path — the `relayManager` allocation/handshake state
machine + magicsock Geneve data path — is a large subsystem (Go ~1700-2000 LOC of stateful client
code) and is **not implemented**. This release makes the fork recognize the framing and peer
capability without choking; the disco demux already gracefully ignores relayed control frames it
can't act on. (The private/custom **DERP map** half of this bead was already satisfied — the fork
honors control-pushed DERP maps.)

## [0.5.23](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.23) - 2026-06-05

**Node-key expiry handling** (`tsr-77q-e`): surface this node's key-expiry state so an embedder can
react (re-authenticate / rotate), mirroring Go's **reactive** model.

- `ts_control::Node::key_expired(now)` / `key_expiry()` (and `chrono`-free `key_expired_at_unix` /
  `key_expiry_unix`): compute expiry from the self-node's `KeyExpiry` exactly as Go does
  (`!KeyExpiry.IsZero() && KeyExpiry.Before(now)`; a key with no expiry never expires).
- `Device::self_key_expiry_unix()` / `Device::self_key_expired()`: expose the current node's expiry
  instant and expired flag.

Per Go, the fork does **not** auto-rotate the node key in the background — Go transitions to
`NeedsLogin` on expiry and re-registers via a stored auth-key or interactive login. The registration
wire path already carries `RegisterRequest::old_node_key` + `expiry` for rotation (set a fresh
`node_key` + the prior `old_node_key` to rotate, or the same key to refresh); this release adds the
client-side *detection* half.

## [0.5.22](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.22) - 2026-06-05

**OIDC ID-token issuance / workload-identity federation** (`tsr-cdv`): a node can now ask control
to mint a short-lived OIDC ID token (JWT) it can present to a third-party relying party (e.g.
AWS/GCP workload-identity federation), mirroring Go `tailscale`'s `id-token` LocalAPI.

- **Wire types** (`ts_control_serde`): `TokenRequest` (`{CapVersion, NodeKey, Audience}`) and
  `TokenResponse` (`{id_token}`), mirroring `tailcfg.TokenRequest`/`TokenResponse`.
- **Noise RPC** (`ts_control::fetch_id_token`): `POST /machine/id-token` over the ts2021 transport,
  returning the signed JWT whose `aud` claim is the requested audience. Requires control capability
  version ≥ 30.
- **API**: `Device::fetch_id_token(audience)` (via a `ControlRunner` delegated-reply message + a
  `Runtime` wrapper). The node is the token *subject*, not the authenticator — this is token
  issuance, not a registration/login path; `RegisterRequest` is unchanged.

(Note: Go has no `ClientID` field and no separate federated-registration wire path — the bead's
"ClientID/Audience" framing maps to this issuance flow, where `Audience` is a per-call runtime input
and there is no `ClientID`. `tsnet.Sys()` is an unrelated generic subsystem accessor and is not
modelled.)

## [0.5.21](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.21) - 2026-06-05

Hardening from a multi-reviewer audit of the v0.5.15–v0.5.20 parity features. No behavior change to
the happy paths; tightens fail-closed posture, removes DoS levers, and adds coverage.

- **TKA: bound recursion on untrusted input** (`ts_tka`). A peer-supplied `NodeKeySignature` CBOR
  blob is now depth-capped (`MAX_SIG_NESTING_DEPTH = 16`) at **decode** time — both the
  signature-chain walk and generic CBOR container nesting — so a deeply-nested blob can no longer
  overflow the stack (DoS). The CBOR decoder also now rejects duplicate map keys (CTAP2/Go parity).
- **TKA: bind nested-credential pubkey** (`ts_tka`). A `SigKind::Credential` reached via a rotation
  wrap must now have its `pubkey` equal the rotation pivot, closing a latent soundness gap vs Go.
- **TKA tests**: added the previously-missing rotation-chain end-to-end test, the nested-credential
  bind test, and the depth-cap rejection test; documented the ZIP-215-vs-standard verifier split in
  `Cargo.toml`. Removed dead `text_string_map`/`Value::TextMap` encoder surface.
- **Taildrop: move blocking fsync off the async runtime** (`ts_runtime::taildrop`). The terminal
  `flush`+`sync_all`+atomic `rename` now run in `tokio::task::spawn_blocking`, so up to 512
  concurrent transfers no longer starve the tokio worker pool. Fail-closed preserved (a finalize
  failure leaves the partial in place, never publishes).
- **peerAPI/Taildrop tests**: added request→response coverage driving the production `BodyReader` +
  `put_file` over real async streams (200/403/400/405, the DoH-route regression guard, and the
  Content-Length cap), plus the previously-untested offset-resume path.
- **Device error fidelity**: `taildrop_*` errors now map to distinct `InternalErrorKind`
  (`BadRequest` / `AlreadyExists` / `NotFound` / `Io`) instead of collapsing every failure into the
  generic `Actor` kind, so callers can act on the actual cause.

## [0.5.20](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.20) - 2026-06-05

**Tailnet Lock (TKA) verification** (`tsr-77q-c`): the client-side signature-chain verification path
of Tailscale's Tailnet Lock, mirroring Go's `tka` package. Fail-closed.

- **`ts_tka` crate**: a dependency-light reimplementation of the TKA verification primitives —
  a CTAP2-canonical CBOR encoder (so a value's signing digest is byte-identical to Go's
  `fxamacker/cbor` CTAP2 output), `AumHash` (BLAKE2s-256 + RFC4648 base32-nopad, the type
  `TkaInfo.head` carries), the `Aum`/`Key`/`NodeKeySignature` wire vocabulary, and an `Authority`
  exposing `node_key_authorized` — the check that a peer's node key is signed by a key trusted under
  the current tailnet-lock state. Signature verification uses ZIP-215 (cofactored) Ed25519 for
  direct/credential signatures (matching Go `ed25519consensus`) and standard Ed25519 for the
  rotation wrap.
- **Netmap threading**: control's `TKAInfo` (head + disablement) is parsed into a domain `TkaStatus`,
  threaded `MapResponse` → `StateUpdate` → `ControlRunner`, and exposed via `Device::tka_status()`.
  The `tailscale::tka` module re-exports the verification engine for embedders.
- **Fail-closed**: any decode/shape/signature failure denies authorization; a credential-only
  signature can never authorize a node; an untrusted authorizing key denies.

**Validation caveat:** the CTAP2-CBOR byte-exactness is asserted by construction and exercised by an
end-to-end Ed25519 sign→verify roundtrip, but has **not** been cross-validated against Go-produced
TKA test vectors. A *failed* verification is always safe to act on (deny); treat a *successful* one
as advisory until vectors land. The node's own NL-key signing (admin side) is out of scope — the
fork's `NetworkLockPublicKey` is modelled as X25519 while Go TKA keys are Ed25519; only client-side
verification (against peers' Ed25519 keys in the authority state) is implemented here.

## [0.5.19](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.19) - 2026-06-05

**Client metrics / observability** (`tsr-77q-b`): a `clientmetric`-style in-process metric registry
plus a `Device::metrics()` Prometheus-text export. (Go `tsnet` exposes no metrics method of its own,
so this is the fork's clean public surface.)

- **`ts_metrics` crate**: a small, dependency-free reimplementation of Go's `util/clientmetric` — a
  process-global registry of named counters/gauges (`Metric::new_counter` / `new_gauge`, `add` /
  `inc` / `set`, single relaxed-atomic increments on hot paths) with a `write_prometheus` exporter
  emitting `# TYPE <name> <kind>\n<name> <value>\n` per metric, name-sorted. Metric names are
  validated to `[A-Za-z0-9_]` (Go `isIllegalMetricRune`).
- **magicsock counters**: the direct-UDP datapath now increments canonical `magicsock_*` counters
  (`magicsock_send_udp`, `magicsock_send_udp_bytes`, `magicsock_send_udp_error`,
  `magicsock_recv_data_udp`, `magicsock_recv_data_bytes_udp`), matching the Go naming convention.
- **`Device::metrics() -> String`** returns the full Prometheus text exposition for the embedder to
  scrape or forward.

## [0.5.18](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.18) - 2026-06-05

**Taildrop file transfer (receive side)** (`tsr-77q-a`): this node can now receive files from
tailnet peers over the peerAPI, mirroring Go Tailscale's Taildrop. Fail-closed and IPv4-only.

- **Path-safe file store** (`ts_runtime::taildrop`): a `TaildropStore` that writes each incoming
  transfer to a `<name>.partial` file and **atomically renames** it to the final name on success
  (non-clobbering ` (n)` suffix on conflict, Go `nextFilename`). `validate_base_name` is the
  security boundary — it rejects path separators, `..`, NUL/control chars, and the reserved
  `.partial`/`.deleted` suffixes before any path is constructed, so a malicious file name can never
  escape the store directory. Supports offset-resume.
- **peerAPI route + router** (`ts_runtime::peerapi`): the peerAPI listener is now a single
  path-routing server (mirroring Go's one-server-many-routes model). `PUT /v0/put/<name>` lands a
  Taildrop file (`200 OK` + `{}\n`; `400` invalid name, `409` in-progress conflict, `405` wrong
  method); `/dns-query` continues to the existing exit-node DoH handler byte-for-byte.
- **Fail-closed access gate**: a `PUT` is accepted only when a Taildrop directory is configured
  (`Config::taildrop_dir`, default `None` = disabled) **and** this node holds the
  `https://tailscale.com/cap/file-sharing` node capability **and** the source IP resolves to a known
  tailnet node. (The per-peer `file-send` peer-capability check is deferred until the packet-filter
  peer-cap map is threaded into the runtime node model — documented in `peerapi.rs`; the surface
  stays fail-closed without it.)
- **Embedder API** (`Device`): `taildrop_waiting_files()`, `taildrop_open_file(name)`, and
  `taildrop_delete_file(name)` let the host application consume received files. `WaitingFile` is
  re-exported from the crate root.

The sender side (`tailscale file cp` / push) and the LocalAPI long-poll are out of scope for this
slice; this is the receive half a peer pushes to.

## [0.5.17](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.17) - 2026-06-05

**Tailscale VIP services / `ListenService`** (`tsr-6b5`): a node can now host a Tailscale **VIP
service** (`svc:<label>`) by binding an overlay listener on the virtual IP address control assigned
that service, mirroring Go `tsnet.Server.ListenService`. Fail-closed throughout.

- **Wire types** (`ts_control_serde`): `ServiceName` (`svc:<label>`), `VipService`,
  `ProtoPortRange`, and `ServiceIpMappings` (the value of the `service-host` node-capability —
  `NODE_ATTR_SERVICE_HOST`), mirroring `tailcfg`. These are the control-assigned service→VIP
  mappings a host learns from its netmap.
- **Domain model** (`ts_control::Node`): a new `service_vips` map (svc-name → VIP IPs) parsed from
  the `service-host` cap, with `service_addresses()` (flattened set) / `service_addresses_for(name)`
  (per-service) accessors and an `is_service_host()` gate. A `validate_service_name` enforces the
  `svc:<dns-label>` shape.
- **Listen gate** (`ts_control::resolve_service_listen` + `Device::listen_service`): binds a
  listener on the service's control-assigned VIP only when the name is valid, the host is **tagged**
  (Go `ErrUntaggedServiceHost`), and control assigned that specific service a VIP — otherwise a
  typed `ServiceError` and the node serves nothing (never a host socket, never an unbound listen).
  Per-service VIP selection ensures a multi-service co-host binds the correct address for each
  service.
- **Netstack acceptance**: control-assigned VIPs are added to the application netstack's
  accepted-address set (the same mechanism as the MagicDNS `100.100.100.100` service IP) so a
  hosted-service listener is reachable by tailnet peers. IPv6 VIPs are dropped when IPv6 is disabled
  on the overlay (the default), consistently in both the accept-set and the listen resolver — the
  fork stays IPv4-only by default.

The advertise→`c2n`-fetch leg (`Hostinfo.ServicesHash` + control's `GET /vip-services`) and the
L3/`Tun` service mode (a TODO in upstream tsnet) are out of scope for this slice; VIP hosting works
from the control-assigned `service-host` mapping a node already receives.

## [0.5.16](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.16) - 2026-06-05

**Tailscale SSH server authorization** (`tsr-l24`): the in-process SSH server now enforces the
control-pushed `SSHPolicy`, brought to Go `tailssh` parity and made **fail-closed**. Previously the
SSH `ChannelServer` accepted *any* known tailnet peer with no policy evaluation; that gap is closed.

- **Wire types** (`ts_control_serde`): `SSHPolicy` / `SSHRule` / `SSHPrincipal` / `SSHAction` /
  `SSHRecorderFailureAction`, mirroring `tailcfg` field-for-field (verbatim lowerCamel JSON tags:
  `ruleExpires`, `sshUsers`, `nodeIP`, `userLogin`, `sessionDuration` (nanoseconds), `notifyURL`,
  …). `MapResponse.SSHPolicy` is now deserialized off the netmap.
- **Policy evaluator** (`ts_control::SshPolicy`): an owned domain model + `evaluate` that reproduces
  Go `evalSSHPolicy` / `matchRule` / `mapLocalUser` — **first-match-wins, default-deny**, with the
  exact `SSHUsers` map semantics (`"*"` wildcard key, `"="` identity map, empty-string value =
  rule does not apply). Principal matching by stable node id / node IP / `any`. Rule-expiry is
  honored and **fails closed**: an unreadable host clock makes time-limited rules look expired
  (deny) rather than perpetually live.
- **Server enforcement** (`Device::authorize_ssh`, `ssh` feature): resolves the connection's source
  IP to a known tailnet peer (unknown ⇒ deny), fetches the current policy (**absent ⇒ deny-all**),
  and evaluates it; `auth_none` rejects on any deny *or* any lookup error. The policy is threaded
  netmap → `StateUpdate` → `ControlRunner` (watch channel) → `Device`.
- **musl-clean isolation guard** (`checks::ssh_isolation`): a new build-gate asserting the `ssh`
  feature (which pulls `russh` → `aws-lc-rs`) stays OFF by default, `dep:russh`-gated, and that
  `aws-lc-rs` is never a direct dependency — so the core tailnet/egress path remains `ring`-only and
  cross-compiles cleanly to musl. The SSH server is meant to run isolated in a separate non-musl
  binary.

Advanced SSH features (session recording / `OnRecordingFailure`, the interactive `holdAndDelegate`
control round-trip) are intentionally out of scope for this basic `ListenSSH` parity slice.

## [0.5.15](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.15) - 2026-06-05

**`ListenFunnel`** (`tsr-jir`): the Tailscale Funnel public-ingress entry point, brought to the same
fail-closed posture as `ListenTLS`. `Device::listen_funnel` validates that the self node may funnel
before doing anything, then attempts to terminate TLS on the overlay netstack — never on a host
socket, never with a self-signed cert, never with a plaintext downgrade.

- **Capability gating mirrors Go `tsnet` exactly** (`ts_control::Node`): `NodeCanFunnel` requires
  BOTH `CapabilityHTTPS` (`"https"`) AND `NodeAttrFunnel` (`"funnel"`) in the node's CapMap, and
  `CheckFunnelPort` reads the allowed ports from the `funnel-ports` cap **key's** `?ports=` query —
  comma-separated single ports (string equality) plus `first-last` inclusive `uint16` ranges. An
  empty / unparseable / missing / wrong-URL ports query denies. The node carries an owned
  `NodeCapMap` populated from the netmap.
- **`FunnelError`** (`NotAllowed` / `PortNotAllowed` / `Cert` / `Unsupported`) and
  `FunnelOptions { funnel_only }` in `ts_control::serve`. `listen_funnel` runs the access check →
  `cert::get_certificate` (which is itself `Unimplemented` in this fork) → and, since a self-hosted
  control plane provides no Tailscale-operated public ingress relay, surfaces
  `FunnelError::Unsupported` rather than bringing a non-functional listener up. Fail-closed.
- **capver-113 ingress signalling**: a new default-`false` `wire_ingress` config knob threads
  through `tailscale::Config` → `ts_control::Config` → the registration and streaming map-request
  `HostInfo`. When set, it advertises `HostInfo.WireIngress` ("would like to be wired up for
  Funnel") to control. `HostInfo.IngressEnabled` is intentionally left `false` — no Funnel endpoint
  ever goes live in this fork, mirroring how Go suppresses `WireIngress` only once ingress is
  actually enabled.
- **`funnel_fail_closed` leak-firewall** (`checks` crate): a new build-gate that scans the
  production (non-test) portion of both `ts_control/src/serve.rs` and `ts_control/src/cert.rs` for
  self-signed cert-minting tokens (`rcgen` / `generate_simple_self_signed` / `self_signed`), so a
  self-signed fallback can never silently regress into the public-TLS termination path. The
  `#[cfg(test)]` cutoff is matched only at column 0 and the file must contain exactly one such
  boundary, closing an evasion vector.

## [0.5.14](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.14) - 2026-06-05

**TUN-mode host integration** (`tsr-248.1`): a new `ts_host_net` crate programs the host routing
table and system resolver so a TUN-mode node's traffic is actually steered into the kernel TUN
interface. Without it the TUN device exists but the OS has no FIB entries pointing tailnet / subnet
/ exit prefixes at it. This is the host-side analogue of `ts_forwarder`'s `RealDialer` anti-leak
chokepoint, and is **off the default (netstack) path** — it only runs in TUN transport mode.

- **`ts_host_net` crate**: a `HostNet` trait (`apply_routes` / `apply_dns` / `teardown`) with
  per-OS implementations — macOS (`route(8)` + `scutil(8)`), Linux (`ip(8)` + `resolvectl(1)`),
  and a typed `Unsupported` error on every other platform (never a silent no-op). Zero new heavy
  dependencies (`ipnet` / `thiserror` / `tracing` only), keeping the musl-clean posture intact.
- **IPv4-only by construction**: `HostRoutes` / `HostDns` carry only `Ipv4Net` / `Ipv4Addr`, so a
  v6 route can never be emitted. A new `ipv4_only_host_net` `checks`-crate grep gate enforces it.
- **Fail-closed**: a partial `apply_*` rolls back its own state before returning `Err`; `teardown`
  reverses exactly what was installed. The TUN actor never pumps packets on an unrouted interface
  and never silently falls back to the netstack.
- **`/0` split-default**: a literal `0.0.0.0/0` exit route is expanded to the reversible
  `0.0.0.0/1` + `128.0.0.0/1` pair (longest-prefix-match wins without clobbering the host default;
  avoids `EEXIST` from `route add default` on macOS). Shared between both platform impls so they
  cannot drift.
- **Host-route gating**: subnet routes are steered into the TUN only when `--accept-routes` is set,
  and the host `/0` only when an exit node is configured (`HostRouteGating`).
- **Anti-injection input guards**: control-supplied DNS match-domains and the (embedder-influenced)
  TUN interface name are validated as strict DNS / interface names before reaching a privileged
  argv or `scutil` stdin script — a domain containing a newline can no longer inject a `scutil`
  verb. DNS programming is inert this slice (empty nameservers ⇒ no-op) until a TUN-mode MagicDNS
  responder exists; pointing the resolver at a dead `100.100.100.100` would black-hole.

## [0.5.13](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.13) - 2026-06-05

Cleanup of two known compromises from the v0.5.12 TUN-mode work; no behavior change to the data or
egress paths.

- **Dedicated error variant** (root `tailscale`): added `InternalErrorKind::UnsupportedInTunMode`.
  Netstack-only `Device` APIs (and the internal `channel()` accessor) now surface this in TUN mode
  instead of overloading the generic `InternalErrorKind::Actor` "internal component unavailable"
  sentinel, so callers can distinguish "wrong transport mode" from a genuine actor failure. The
  `ts_runtime` `UnsupportedInTunMode` / `TunUnavailable` kinds map to it.
- **`ts_transport_tun` serde feature fixed**: the `serde` feature now also enables `ipnet/serde`, so
  the `Config` struct (which holds an `ipnet::IpNet`) actually derives working
  `Serialize`/`Deserialize`. Added a gated `config_serde_round_trip` test.

## [0.5.12](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.12) - 2026-06-05

**TUN-mode transport**, gated behind a new default-off `tun` Cargo feature. A node can now run its
application data path over a real kernel TUN interface (`utun` on macOS, `/dev/net/tun` on Linux)
instead of the userspace smoltcp netstack, selected via a new `Config::transport_mode`
(`TransportMode::Netstack` — the default — or `TransportMode::Tun(TunConfig { name, mtu })`). This
brings the fork toward Go `tsnet`'s TUN/`Up`-style data path while leaving the default userspace
posture byte-for-byte unchanged.

**The forwarder / exit-node egress path is UNCHANGED and stays hardcoded IPv4 in both modes** —
TUN mode swaps only the *application* data path, never the forwarder. The real-origin-IP isolation
invariant and its `checks`-crate grep gate are untouched.

- **Feature gate** (`ts_runtime`, root `tailscale`): the `tun` feature is **off by default**. With
  it off, no TUN code compiles and the default dependency graph is unchanged (`ts_transport_tun`
  does not enter it). `tun-rs` is off the `ring`-only egress path, so the musl-clean egress
  invariant holds.
- **Transport selection** (`ts_runtime::Runtime::spawn`): branches on `Config::transport_mode`.
  Netstack mode spawns the application netstack + MagicDNS responder + fallback-TCP registry as
  before; TUN mode spawns a `TunActor` on the same overlay seam instead. **Fail-closed, no silent
  fallback:** requesting `Tun` in a build without the `tun` feature is a hard error
  (`ErrorKind::TunUnavailable`), never a silent downgrade to netstack.
- **`TunActor`** (`ts_runtime::tun_actor`): creates the device lazily on the first netmap update
  (the tailnet `/32` prefix is assigned by control at runtime), then runs a two-task pump moving
  packets between the kernel interface and the dataplane. Device-creation failure (e.g. missing
  root / `CAP_NET_ADMIN`) logs a single error and leaves the actor idle — **no packets flow, no
  leak** — rather than falling back.
- **Crate hardening** (`ts_transport_tun`): `AsyncTunTransport::new` now maps a
  `PermissionDenied` device-open to the typed `Error::RootUserRequired` (previously a dead
  variant), dead code removed.
- **In TUN mode there is no application netstack**: netstack-only `Device` APIs (`udp_bind`,
  `tcp_listen`, `tcp_connect`, `register_fallback_tcp_handler`, …) return an error
  (`ErrorKind::UnsupportedInTunMode`); control-plane and peer-lookup APIs are unaffected.
  `register_fallback_tcp_handler` is now fallible (returns `Result`) to reflect this.

Note: true Go-`tsnet` TUN parity also requires host **route and DNS programming** (Go's
`router`/`dns` engines) so the OS actually sends overlay traffic to the interface; that is tracked
as a follow-up and is out of scope for this data-path seam.

## [0.5.11](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.11) - 2026-06-05

IPv6 **on the tailnet overlay**, gated and default-off. A new runtime flag `Config::enable_ipv6`
(`false` by default — the node stays IPv4-only) opts a node into native IPv6 overlay addressing,
disco candidates, and MagicDNS AAAA. This brings overlay IPv6 to parity with Go `tsnet`'s
`--ipv6`-style posture while keeping the fork's IPv4-only default intact.

**The flag governs only the overlay. It has no effect on the exit-node / forwarder egress path,
which stays hardcoded IPv4 regardless** — the real-origin-IP isolation invariant. This is now
enforced two ways: a public-API guard test (`ts_forwarder/tests/ipv4_only_guard.rs`) asserts every
dialer errors on an IPv6 destination, and a CI grep gate (`ipv4_only_forwarder` in the `checks`
crate, run by `cargo run -p checks`) fails the build if any IPv6 bind/connect/gate token appears in
`ts_forwarder/src/`.

- **Underlay bind** (`ts_runtime::direct`): with the gate on, binds dual-stack `[::]:0` (single
  socket serving native v6 and v4-mapped v4); with the gate off, binds `0.0.0.0:0` as before. The v6
  bind **fails inert** — if the host has IPv6 disabled at the kernel, it warns and falls back to
  IPv4-only rather than failing to come up.
- **Disco candidates** (`ts_magicsock`): with the gate on, IPv6 endpoints that are valid global
  unicast (not loopback / link-local / ULA / multicast / unspecified) become ping candidates; with
  the gate off, all IPv6 candidates are rejected. STUN stays IPv4-only.
- **Netstack addressing** (`ts_runtime::netstack_actor`): with the gate on, the node's IPv6 /128
  overlay address is assigned alongside the IPv4 /32. The `ts_netstack_smoltcp_core` interface
  address capacity was raised (`iface-max-addr-count-5`) so the v4 + v6 + MagicDNS + dual loopback
  address set no longer silently overflows.
- **MagicDNS** (`ts_runtime::magic_dns`): with the gate on, AAAA queries for tailnet names answer the
  peer's overlay IPv6; with the gate off, AAAA returns NODATA (`NOERROR` + empty answer) and tailnet
  AAAA is never forwarded upstream.

## [0.5.10](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.10) - 2026-06-04

Foreign-language binding parity: the C FFI (`ts_ffi`), Python (`ts_python`, PyO3), and Elixir
(`ts_elixir`, Rustler NIF) bindings now expose the same five capability lanes the native `tailscale`
crate already had, bringing each binding to feature parity with Go `tsnet`'s surface. Pure binding
plumbing — no change to the native API or its semantics.

- Lane 1 (Status/WhoIs): `status`, `whois`, and a one-shot `netmap` snapshot in all three bindings.
  Status/StatusNode/WhoIs are marshaled idiomatically (visitor-callback structs in C; `IntoPyObject`
  in Python; `NifStruct` in Elixir). `online` maps to tri-state (1/0/-1, None/bool, `true/false/nil`);
  `allowed_routes` to CIDR strings; `capabilities` to `(name, [values])` pairs.
- Lane 2 (MagicDNS): `resolve(name) -> Option<ipv4>` and `connect_by_name(name, port)` returning the
  binding's existing TCP-stream handle type.
- Lane 3 (Forwarding config): the 8 forwarding fields (`accept_routes`, `exit_node`,
  `advertise_routes`, `advertise_exit_node`, `forward_tcp_ports`, `forward_udp_ports`,
  `forward_all_ports`, `forward_exit_egress`) are accepted from each binding's config constructor and
  threaded into `tailscale::Config`.
- Lane 4 (Ping): `ping(addr, timeout_ms)` returning RTT in milliseconds.
- Lane 5 (TLS/Serve): full `ServeConfig`/`ServeTarget` marshaling plus `get_certificate` and
  `listen_tls`. **Fail-closed (sacred):** issuance is `Unimplemented` in this fork, so both surfaces
  always propagate the native `CertError` (negative return / raised exception / `{:error, reason}`)
  and never self-sign or fabricate success.
- C FFI exposes the new types without a doubled prefix (`status_node` → `ts_status_node` via
  cbindgen); `tailscale.h` is regenerated at build time (gitignored).

## [0.5.9](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.9) - 2026-06-04

Full exit-node DNS proxy (peerAPI DoH) parity with Go `tsnet`. When this node is selected as a
peer's exit node, it now answers that peer's recursive DNS over the overlay; and when this node has
selected an exit node, its own recursive lookups are delegated to that exit node's DoH endpoint
instead of leaking to a local resolver.

- Feat (server): a peerAPI DoH server (`/dns-query`, RFC 8484 over HTTP/1.1 on the encrypted overlay)
  shares the same `decide` path as the local MagicDNS responder, so authoritative MagicDNS records
  (peer names, control-pushed `ExtraRecords`, PTR) are answered identically. Binds the overlay IPv4
  at `Config::peerapi_port`. Supports `POST` (body is the raw DNS message) and
  `GET ?dns=<base64url>`.
- Feat (client): when an exit node is active, the MagicDNS responder delegates catch-all **recursive**
  forwards to the exit node's peerAPI DoH endpoint over the overlay (`forward_doh`). Deliberately
  configured split-DNS routes always stay on their configured upstreams (never delegated). Resolvers
  marked `use_with_exit_node` are kept local, mirroring Go's `UseWithExitNode`.
- Feat (control): `Node::peerapi_doh_url` / `peerapi_doh_addr` expose a peer's DoH endpoint
  (IPv4-only), gated on `peerapi_dns_proxy || cap >= PEER_CAN_PROXY_DNS` (CapabilityVersion 26) and a
  non-WireGuard-only peer. `route_updater` publishes the active exit node so the responder can
  resolve its DoH address once.
- Anti-leak / fail-closed (sacred): server recursion is gated behind `forward_exit_egress` — a node
  that hasn't opted into exit egress answers a recursive query `REFUSED`, never resolving a peer's
  public name through its own host resolver (the cloud host's real IP can't leak). Names in control's
  `ExitNodeFilteredSet` are `REFUSED`. Client delegation is fail-closed: any DoH connect/HTTP/timeout
  failure resolves to NXDOMAIN — **never a silent fallback to a local resolver**. All sockets are on
  the overlay netstack (`0.0.0.0:0`), never a host socket; IPv4-only. Requests and responses are
  size-capped; concurrent in-flight requests are bounded.

## [0.5.8](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.8) - 2026-06-04

`tsnet.Server.RegisterFallbackTCPHandler` parity: an embedder can now register a callback consulted
for every **inbound TCP flow that matches no explicit `Device::tcp_listen` listener**, mirroring Go
`tsnet`'s fallback-handler contract.

- Feat: `Device::register_fallback_tcp_handler(cb)` returns a `#[must_use]` `FallbackTcpHandle` that
  deregisters on drop (mirrors the `unregister func()` Go returns). The callback receives the
  `(src, dst)` `SocketAddr` pair and returns a `FallbackDecision` — `(None, false)` declines (the
  next handler is tried), `(Some(handler), true)` claims the flow, and `(None, true)` claims and
  rejects it. Multiple handlers dispatch in registration order; the first to intercept wins.
- Feat: read-only `BoundPorts` query on the netstack listener registry
  (`CreateSocket::bound_tcp_ports`) so the fallback manager never binds a competing any-IP listener
  on a port the embedder already serves with an explicit `tcp_listen`.
- How it works: a raw `(Ipv4, Tcp)` observer socket suppresses smoltcp's unmatched-SYN RST and
  reveals each SYN's destination port; the manager lazily materializes a per-port any-IP listener
  and dispatches accepted flows to the registered handlers. The observer runs **only while at least
  one handler is registered** — started on the first registration, torn down on the last
  deregistration — so the netstack's default **fail-closed RST** behavior stays pristine when no
  handler is installed.
- Anti-leak / DoS bounds: flows no handler claims are **closed (fail-closed), never direct-dialed**;
  the observer never creates a host socket. Per-port listeners are capped (`MAX_PORTS = 1024`),
  idle-reaped (120 s), and per-port in-flight flows are bounded (`MAX_INFLIGHT = 512`). IPv4-only.

## [0.5.7](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.7) - 2026-06-04

Documentation correction (no code change): the TLS-certificate seam (`ts_control::cert`) described
a control protocol that **does not exist** in real Tailscale, which would have led a future
implementer to build the wrong thing.

- Docs: corrected `ts_control/src/cert.rs` (and the matching `serve.rs` / `src/lib.rs` doc
  references) to describe the **actual** tsnet certificate protocol. There is **no**
  `POST /machine/<machineKey>/cert/<domain>` "ACME-over-control" endpoint — the node itself is the
  ACME client and talks **directly to Let's Encrypt**; control's only role is to publish the
  **DNS-01** challenge TXT (`_acme-challenge.<name>`) via `POST /machine/set-dns` over the Noise
  (ts2021) channel, with `NodeKey` carried in the request body (`SetDNSRequest`) and an empty
  `SetDNSResponse{}` on 200. (DNS-01 is for `*.ts.net`; TLS-ALPN-01 is for Funnel/BYO; HTTP-01 is
  unused.) Updated `MISSING_CERT_RPC` and the `CertError::Unimplemented` detail to name the real
  missing pieces: a client-side ACME engine plus a `set-dns` Noise RPC.
- Docs: recorded the **deployment caveat** explaining why issuance stays a fail-closed stub rather
  than being built now — the fork's control target is **a self-hosted control plane**, which returns **HTTP 501
  NotImplemented** for `/machine/set-dns`, so a client-side ACME engine could not complete a DNS-01
  challenge against a self-hosted control plane regardless. The fail-closed contract is unchanged:
  `get_certificate` / `listen_tls` still return `CertError::Unimplemented` after the tailnet-name
  check, never self-signing and never downgrading to plaintext.

## [0.5.6](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.6) - 2026-06-04

Documentation hygiene (no code change): the README's "Unsupported" list contradicted its own
"Implemented" section and the actual code.

- Docs: removed **Split DNS** and **upstream/recursive DNS forwarding** from the README's
  "Unsupported features" list — both are implemented and wired end-to-end (`ts_control::dns`
  longest-suffix `routes` + `fallback_resolvers`/`resolvers` recursive forwarding, decided in
  `ts_runtime::magic_dns`). The stale entry claimed "non-tailnet queries are not forwarded ...
  fail-closed by design", directly contradicting the "Implemented" MagicDNS entry, which correctly
  states that configuring `fallback_resolvers` opts in to forwarding. Added an explicit Split-DNS
  bullet to the "Implemented" list (longest-suffix route match; empty route list = negative route =
  NXDOMAIN; recursive forwarding applies only when no route matches). Fail-closed remains the
  default (NXDOMAIN, never forwarded) when no route and no resolver is configured.

## [0.5.5](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.5) - 2026-06-04

Review-driven test hardening of the v0.5.4 STUN cleanup (no behavior change; tests and one
signature/doc tidy).

- Tests: close the two coverage gaps a review found in the active-STUN receive path. A
  matched-transaction-id Binding Success whose body is hostile — wrong message type, wrong magic
  cookie, or a lying XOR-MAPPED-ADDRESS attribute length — is now asserted to be consumed (we did
  send that txid) yet learn no reflexive address, pinning that a matched-but-malformed frame can
  never inject a forged endpoint. A second test pins the v0.5.4 contract that the 96-bit
  transaction id is the *sole* anti-spoof match: a valid Binding Success for an in-flight txid is
  accepted even when its UDP source differs from the probed server (legitimate under NAT/hairpin),
  proving the server address is deliberately neither stored nor matched.
- Cleanup: `probe_stun_servers_once` now takes `&MagicSock` instead of `&Arc<MagicSock>` (the Arc
  was never cloned), and a redundant opening clause in the `tcp_buffer_size` memory-at-scale doc
  was tightened.

## [0.5.4](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.4) - 2026-06-04

Review-driven hardening of the v0.5.3 active-STUN + `tcp_buffer_size` work (no behavior change to
the shipped feature; tests, docs, and an internal cleanup).

- Cleanup: the STUN in-flight map (`MagicSock`) no longer stores the per-request server address —
  it was never read for response matching, and storing it falsely implied source-address pinning.
  The 96-bit transaction id is and remains the sole anti-spoof match (a STUN reply may legitimately
  arrive from a different source under NAT/hairpin); the map is now keyed `txid → sent-Instant` for
  TTL pruning only, and the field/TTL docs are corrected to say so.
- Tests: added coverage for the previously-untested seams — the `stun_servers_v4` anti-DNS-leak
  filter (FixedAddr-v4-with-port kept; `UseDns`/`Disable`/no-`stun_port` skipped), the per-tick STUN
  prober fan-out (emits a well-formed 20-byte Binding Request to a v4 server; empty server list is a
  no-op falling back to pong-harvest), and the `tcp_buffer_size` runtime seam (`None` ⇒ netstack
  default, `Some(n)` ⇒ override reaching both netstacks). Consolidated the duplicate STUN wire-format
  test encoders into one canonical `crate::stun::test_support` helper.
- Docs: documented the `tcp_buffer_size` memory cost at scale — buffers are allocated eagerly per
  socket (~512 KiB/socket at the 256 KiB default), so ~1,000 concurrent forwarded flows pin ~512 MB,
  a real fraction of a 4 GB exit node. Operators forwarding many concurrent flows on small boxes
  should lower the knob (see the new exit-node section of `AGENTS.md` and the
  `ts_netstack_smoltcp_core` config doc). The `stun_servers_from_regions` helper carries a loud
  "do not loosen to `UseDns`" anti-leak note.

## [0.5.3](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.3) - 2026-06-04

Direct-path NAT-traversal completion plus a netstack throughput knob (`docs/PARITY_ROADMAP.md`).

- Added: **leak-safe active STUN** for reflexive-endpoint discovery. A periodic prober sends
  RFC 5389 Binding Requests over the *single existing bound IPv4 MagicSock socket* (no second
  socket, no IPv6, no DNS egress) and harvests the reflexive (public) endpoint from the response,
  feeding the same `note_reflexive` chokepoint as the disco pong-harvest path. The STUN codec is
  hand-rolled with zero new dependencies, fully bounds-checked, and fail-closed: only `FixedAddr`
  IPv4 STUN servers from the derp map are probed (`UseDns` servers are skipped to avoid a DNS-leak
  path), the 96-bit transaction id is the authoritative anti-spoof match, the in-flight set is
  bounded (16 entries, 5 s TTL), and an unknown/stale/malformed response learns nothing. This
  completes the direct-path orchestration so a node can discover its public endpoint without
  relying solely on DERP pong-harvest.
- Added: `Config::tcp_buffer_size`, a per-deployment knob for the userspace netstack's per-socket
  TCP send/receive window, threaded `tailscale::Config` → `ts_control::Config` (transport-only) →
  the runtime's netstack configuration (applies to both the application and forwarder netstacks).
  The default per-direction buffer is raised from 16 KiB to **256 KiB**: smoltcp has no TCP window
  auto-tuning, so the old 16 KiB window capped a single flow to ~1.6 Mbps at an 80 ms RTT, visibly
  throttling large model-API responses. `None` uses the netstack default; lower it on
  memory-constrained deployments running many concurrent sockets.
- Docs: corrected the README and crate-level docs that claimed all communication relies on DERP
  relays — direct peer-to-peer NAT traversal (STUN-discovered endpoints + disco, with `CallMeMaybe`
  hole-punching over DERP) is implemented, with DERP as the fallback when no direct path exists.
  Also clarified that MagicDNS only fails closed (NXDOMAIN, never forwarded upstream) *by default*;
  configuring `fallback_resolvers` opts in to forwarding non-tailnet names upstream.

## [0.5.2](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.2) - 2026-06-04

Tier 2 of the tsnet full-parity roadmap (`docs/PARITY_ROADMAP.md`).

- Added: control `MapRequest` now carries requested tags (`HostInfo.RequestTags`), wired from
  `Config::tags` through the map-request builder on both initial connect and reconnect, so a
  tag-keyed control ACL (e.g. a a self-hosted control plane route auto-approver) can match this node.
- Added: ephemeral registration is now config-driven (`Config::ephemeral`, default `true`)
  instead of hardcoded. A persistent exit node or subnet router can set it to `false` so
  control will not GC it out of the tailnet during a brief disconnect.
- Added: netmap stream resumption on reconnect. The client now tracks the control-issued map
  session handle and per-response sequence number, and offers the last `(handle, seq)` on
  reconnect so control can resume the netmap stream after a drop instead of always restarting
  a full netmap (both resume and full-restart paths are handled safely).
- Added (product capability, beyond strict tsnet parity): upstream **proxy egress** for exit
  nodes. `ProxyExitDialer` (a `RealDialer`) egresses exit-node flows via a SOCKS5
  (RFC 1928/1929) or HTTP `CONNECT` upstream — hand-rolled with zero new dependencies — so a
  cloud exit node can route the traffic it egresses through a residential proxy
  and never expose its own origin IP. It is now fully wired
  through the config chain: `Config::exit_proxy` (`ExitProxyConfig` / `ExitProxyScheme`) →
  `ts_control::Config` (transport-only) → `ForwarderConfig` → the forwarder's dialer selection.
  Strictly opt-in and **fail-closed**: only consulted when `forward_exit_egress` is set, and any
  proxy connect/handshake failure drops the flow rather than dialing direct (UDP fails closed
  with `ProxyUdpUnsupported`, handshake failures with `ProxyHandshake`), so the real origin IP
  never leaks. Without an `exit_proxy`, exit egress uses `HostExitDialer`; with neither, the
  default `DirectDialer` structurally refuses exit egress. See the proxy-egress section of
  `AGENTS.md`.
- Fixed: `HostInfo.App` / `HostInfo.IPNVersion` (the client build string the tailnet admin sees)
  were silently dropped on connect because the map-request builder rebuilt the request without
  them; they are now threaded through via a `client_info` builder setter.
- Hardened: the resumed map-session handle is bounded (≤256 bytes) and sanitized
  (ASCII-graphic) before being stored or logged, and `seq` resets to `0` on a handle change —
  closing a log-injection / unbounded-memory vector on a hostile control response.
- Security: the proxy dialer rejects forbidden exit destinations (loopback / link-local /
  unspecified) via an SSRF guard, and `ProxyConfig`'s `Debug` redacts proxy credentials.

## [0.5.1](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.1) - 2026-06-04

Hardening pass over the Tier 1 direct-path code (review-driven fixes).

- Security: `CallMeMaybe` over DERP is now gated on a netmap-membership check before its
  endpoints are learned; relayed Ping fails closed instead of being honored. The
  `BindingVerifier` signature is now `Fn(&DiscoPublicKey, Option<&NodePublicKey>) -> bool`:
  `Some(claimed)` demands an exact node-key match (Ping), `None` is membership-only
  (CallMeMaybe). An absent verifier fails closed (frame dropped), and the absence is warned
  once.
- Security: disco `Pong` is now rejected when its UDP source address differs from the address
  that was pinged, closing a path-confirmation spoofing vector; the learned reflexive-address
  set is capped (`MAX_REFLEXIVE_ADDRS`).
- Reliability: shared `RwLock`s recover from poisoning instead of cascading a single task
  panic into every other flow (kameo actors still isolate per-flow panics); periodic disco
  intervals use `MissedTickBehavior::Delay`.
- Tests: added coverage for fail-closed Ping with no verifier, membership-gated CallMeMaybe,
  relayed-Ping drop, source-address Pong rejection, and forbidden-endpoint filtering.

## [0.5.0](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.5.0) - 2026-06-04

Tier 1 of the tsnet full-parity roadmap (`docs/PARITY_ROADMAP.md`).

- Security: enforce the disco↔node-key binding in the netmap-owning layer. Inbound disco
  pings now cross-check `claimed_node_key` against the control netmap and fail closed on
  mismatch or unknown disco key (no pong, no learned path). Resolves the `TODO(parity)`.
- Added: inbound disco-over-DERP demux. DERP-relayed `CallMeMaybe` frames are now decoded
  and their endpoints learned (through the existing `is_pingable_candidate` sanitizer);
  relayed Ping/Pong are dropped and non-disco frames still reach the dataplane.
- Added (CI/build): static musl build lanes (`aarch64`/`x86_64-unknown-linux-musl`) with the
  `ssh`/`aws-lc-rs` feature off, keeping the ring-only egress path musl-clean; a guard fails
  the build if `aws-lc-rs` enters the graph.

## [0.4.0](https://github.com/GeiserX/tailscale-rs/releases/tag/v0.4.0) - 2026-06-03

Initial tailscale-rs parity release (fork of tailscale/tailscale-rs).

- Added (Rust API): Experimental support for user-defined tailnet SSH servers using
  [`russh`](https://docs.rs/russh/latest/russh/) and (optionally)
  [`ratatui`](https://docs.rs/ratatui/latest/ratatui/).
  [#178](https://github.com/tailscale/tailscale-rs/pull/178).
- Hardened the tsnet-parity dataplane (anti-leak, bounds, panic-safety).

## [0.3.3](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.3) - 2026-05-20

- Fixed: don't generate `tailscale.h` on publish.
  [#196](https://github.com/tailscale/tailscale-rs/pull/196).
- Fixed: Elixir CI/CD publishing infrastructure.
  [#197](https://github.com/tailscale/tailscale-rs/pull/197).

## [0.3.2](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.2) - 2026-05-20

Partial release; this version is tagged and published to PyPI, but was not published to crates.io or hex.pm.

- Fixed: removed `std` dependency from `ts_netstack_smoltcp_core`.
  [#194](https://github.com/tailscale/tailscale-rs/pull/194).

## [0.3.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.1) - 2026-05-20

Partial release; this version is tagged and published to PyPI, but was not published to crates.io or hex.pm.

- Fixed: Python CI/CD publishing infrastructure.
  [#191](https://github.com/tailscale/tailscale-rs/pull/191).
- Fixed: Rust CI/CD publishing infrastructure.
  [#193](https://github.com/tailscale/tailscale-rs/pull/193).

## [0.3.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.0) - 2026-05-19

Internal release; this version is tagged, but was not published to any package repositories.

- **Breaking** (Rust API): exports `config`, `netstack`, and `keys` modules and moves some functionality
  from the crate root to these modules. Replaces `load_key_file` with `Config::default_with_key_file`.
  Exports a few more types so fewer users will have to depend on internal crates.
  [#105](https://github.com/tailscale/tailscale-rs/pull/105).
- **Breaking** (Rust API, ts_netstack_smoltcp, ts_control): errors have been refactored, some minor
  changes to APIs around errors.
  [#154](https://github.com/tailscale/tailscale-rs/pull/154).
- Added (Rust API): load configuration options from environment variables. Adds `config::auth_key_from_env`
  and `config::Config::default_from_env`.
  [#97](https://github.com/tailscale/tailscale-rs/pull/97).
- Added (Rust API, Python, Elixir): `Device::self_node`.
  [#147](https://github.com/tailscale/tailscale-rs/pull/147).
- Added (Python and Elixir bindings): optional configuration parameters.
  [#140](https://github.com/tailscale/tailscale-rs/pull/140) and [#148](https://github.com/tailscale/tailscale-rs/pull/148).
- Fixed (ts_netstack_smoltcp): big improvement to TCP accept performance.
  [#141](https://github.com/tailscale/tailscale-rs/pull/141).
- Updated MSRV to 1.94.1.
  [#181](https://github.com/tailscale/tailscale-rs/pull/181).

## [0.2.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.2.0) - 2026-04-15

Initial public release.

## 0.1.0

Hello, world!
