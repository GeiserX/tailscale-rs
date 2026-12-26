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
