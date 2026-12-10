//go:build geiserx_tka_wire

// Emits ts_runtime/testdata/tka_signed_netmap.json: map-poll frames, as Go's control encodes them
// (encoding/json of tailcfg.MapResponse), whose nodes carry Tailnet Lock node-key signatures made
// with tailscale.com/tka, plus the genesis AUM of the authority that signed them, Go's
// NodeKeyAuthorized verdict for every node key and signature the frames and their folds pair (and
// for the pairs the runtime tests make by editing the frames), and the rotation details Go reads
// from the rotation signature.
//
// gen.sh copies this file into a copy of tailscale.com v1.106.0 and runs it there. Every key comes
// from a fixed seed, and Ed25519 signing is deterministic, so a second run gives identical bytes.
// Addresses are from RFC 5737's documentation range.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"

	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

func seed(name string) []byte {
	s := sha256.Sum256([]byte("geiserx tka_wire " + name))
	return s[:]
}

func tlKey(name string) key.TLPrivate {
	var k key.TLPrivate
	text := "nlpriv:" + hex.EncodeToString(ed25519.NewKeyFromSeed(seed(name)))
	if err := k.UnmarshalText([]byte(text)); err != nil {
		panic(err)
	}
	return k
}

func nodeKey(name string) key.NodePublic {
	return key.NodePrivateFromRaw32(mem.B(seed(name))).Public()
}

// signNodeKey is ipnlocal's signNodeKey (ipn/ipnlocal/tailnet-lock.go), which is unexported.
func signNodeKey(nodeInfo tailcfg.TKASignInfo, signer key.TLPrivate) tkatype.MarshaledSignature {
	p, err := nodeInfo.NodePublic.MarshalBinary()
	if err != nil {
		panic(err)
	}
	sig := tka.NodeKeySignature{
		SigKind:        tka.SigDirect,
		KeyID:          signer.KeyID(),
		Pubkey:         p,
		WrappingPubkey: nodeInfo.RotationPubkey,
	}
	if sig.Signature, err = signer.SignNKS(sig.SigHash()); err != nil {
		panic(err)
	}
	return sig.Serialize()
}

func marshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func node(id tailcfg.NodeID, stableID string, k key.NodePublic, sig tkatype.MarshaledSignature) *tailcfg.Node {
	return &tailcfg.Node{
		ID:           id,
		StableID:     tailcfg.StableNodeID(stableID),
		Name:         stableID + ".example.ts.net.",
		Key:          k,
		KeySignature: sig,
		Addresses:    []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(id)}), 32)},
	}
}

func main() {
	trusted := tlKey("trusted")
	authority, genesis, err := tka.Create(tka.ChonkMem(), tka.State{
		Keys:              []tka.Key{{Kind: tka.Key25519, Public: trusted.Public().Verifier(), Votes: 1}},
		DisablementValues: [][]byte{tka.DisablementKDF(seed("disablement"))},
		StateID1:          1,
		StateID2:          2,
	}, trusted)
	if err != nil {
		panic(err)
	}

	self, signed, unsigned, otherSig := nodeKey("self"), nodeKey("signed"), nodeKey("unsigned"), nodeKey("other-sig")
	rotated, stale, renewing, credNode := nodeKey("signed-rotated"), nodeKey("signed-stale"), nodeKey("renewing"), nodeKey("credential")
	rotation := tlKey("signed-rotation")

	selfSig := signNodeKey(tailcfg.TKASignInfo{NodePublic: self}, trusted)
	signedSig := signNodeKey(tailcfg.TKASignInfo{NodePublic: signed, RotationPubkey: rotation.Public().Verifier()}, trusted)
	rotatedSig, err := tka.ResignNKS(rotation, rotated, signedSig)
	if err != nil {
		panic(err)
	}
	renewingSig := signNodeKey(tailcfg.TKASignInfo{NodePublic: renewing}, trusted)
	rotatedDetails, err := authority.NodeKeyAuthorizedWithDetails(rotated, rotatedSig)
	if err != nil {
		panic(err)
	}

	// A node that joined with a wrapped auth key: a SigCredential by the trusted key delegating to
	// the wrapping key, and a SigRotation over it for the node key (tka.SignByCredential).
	credPriv := ed25519.NewKeyFromSeed(seed("credential-wrapping"))
	wrapped := tka.NodeKeySignature{
		SigKind:        tka.SigCredential,
		KeyID:          trusted.KeyID(),
		WrappingPubkey: credPriv.Public().(ed25519.PublicKey),
	}
	if wrapped.Signature, err = trusted.SignNKS(wrapped.SigHash()); err != nil {
		panic(err)
	}
	credSig, err := tka.SignByCredential(credPriv, &wrapped, credNode)
	if err != nil {
		panic(err)
	}

	full := tailcfg.MapResponse{
		Node: node(1, "self", self, selfSig),
		Peers: []*tailcfg.Node{
			node(2, "signed", signed, signedSig),
			node(3, "unsigned", unsigned, nil),
			node(4, "other-sig", otherSig, signedSig), // another node's signature
			node(7, "credential", credNode, credSig),
		},
	}
	// A netmap in which a second node presents the signed peer's rotated key and rotation
	// signature: the rotation makes the first node's key obsolete (Go rotationTracker).
	rotatedFull := tailcfg.MapResponse{
		Node: node(1, "self", self, selfSig),
		Peers: []*tailcfg.Node{
			node(2, "signed", signed, signedSig),
			node(5, "signed-rotated", rotated, rotatedSig),
		},
	}
	// Control rotates the signed peer's node key, with the rotation signature its own lock key made.
	rotationPatch := tailcfg.MapResponse{PeersChangedPatch: []*tailcfg.PeerChange{
		{NodeID: 2, Key: &rotated, KeySignature: rotatedSig},
	}}
	// A netmap with the signed peer and a second, separately signed peer.
	renewalFull := tailcfg.MapResponse{
		Node: node(1, "self", self, selfSig),
		Peers: []*tailcfg.Node{
			node(2, "signed", signed, signedSig),
			node(6, "renewing", renewing, renewingSig),
		},
	}
	// Control moves the second peer to the signed peer's rotated key, the key in one patch and
	// its rotation signature in the next. Go folds both before it filters the netmap, and the
	// rotation makes the signed peer's key obsolete.
	renewalPatches := tailcfg.MapResponse{PeersChangedPatch: []*tailcfg.PeerChange{
		{NodeID: 6, Key: &rotated},
		{NodeID: 6, KeySignature: rotatedSig},
	}}
	// Control moves the peer to a key that no signature covers, without a new signature.
	stalePatch := tailcfg.MapResponse{PeersChangedPatch: []*tailcfg.PeerChange{
		{NodeID: 2, Key: &stale},
	}}

	verdicts := map[string]bool{}
	for name, c := range map[string]struct {
		k   key.NodePublic
		sig tkatype.MarshaledSignature
	}{
		"self":           {self, selfSig},
		"signed":         {signed, signedSig},
		"unsigned":       {unsigned, nil},
		"other-sig":      {otherSig, signedSig},
		"signed-rotated": {rotated, rotatedSig},
		"credential":     {credNode, credSig},
		"renewing":       {renewing, renewingSig},
		// full_map then stale_patch: the patch moves the key and leaves signedSig in place.
		"signed-stale": {stale, signedSig},
		// The folds of a key patch whose signature patch is left out (edits the tests make):
		// rotation_patch without its KeySignature, and renewal_patches without its second patch.
		"signed-rotated-key-only":   {rotated, signedSig},
		"renewing-rotated-key-only": {rotated, renewingSig},
		// A signature moved onto a key it was not made for (more edits the tests make).
		"signed-with-renewing-sig":  {signed, renewingSig},
		"unsigned-with-rotated-sig": {unsigned, rotatedSig},
	} {
		verdicts[name] = authority.NodeKeyAuthorized(c.k, c.sig) == nil
	}

	out := map[string]any{
		"source":              "tailscale.com v1.106.0 tka + encoding/json of tailcfg.MapResponse (tests/vectors/gen/tka_wire)",
		"genesis_aum":         genesis.Serialize(),
		"trusted_key_seed":    seed("trusted"),
		"full_map":            marshal(full),
		"rotated_full_map":    marshal(rotatedFull),
		"rotation_patch":      marshal(rotationPatch),
		"stale_patch":         marshal(stalePatch),
		"renewal_full_map":    marshal(renewalFull),
		"renewal_patches":     marshal(renewalPatches),
		"node_key_authorized": verdicts,
		// The node keys Go's rotationDetails names as rotated away by the rotation signature.
		"rotated_prev_node_keys": rotatedDetails.PrevNodeKeys,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
