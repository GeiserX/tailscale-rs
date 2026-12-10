//go:build geiserx_register_resign

// Emits ts_control/testdata/register_resign.json: the register exchange of Go's doLoginOrRegen
// when control asks a node to re-sign its node-key signature (control/controlclient/direct.go).
//
//   - The node's old node-key signature: a Direct signature by the trusted key, with the node's
//     tailnet-lock key as its rotation (wrapping) key, as ipnlocal's signNodeKey makes it.
//   - The RegisterResponse control sends with it (encoding/json of tailcfg.RegisterResponse), and a
//     plain one, whose nil signature Go encodes as null.
//   - What the node's second doLogin sends: tka.ResignNKS of that signature for the new node key,
//     and the RegisterRequest carrying it.
//   - RegisterRequests carrying the old signature cut by one and two bytes, whose base64 is padded.
//
// gen.sh copies this file into a copy of tailscale.com v1.106.0 and runs it there. Every key comes
// from a fixed seed, and Ed25519 signing is deterministic, so a second run gives identical bytes.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"

	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

func seed(name string) []byte {
	s := sha256.Sum256([]byte("geiserx register_resign " + name))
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

func main() {
	trusted := tlKey("trusted")
	nodeLock := tlKey("node-lock")
	oldKey, newKey := nodeKey("old"), nodeKey("new")
	oldSig := signNodeKey(tailcfg.TKASignInfo{NodePublic: oldKey, RotationPubkey: nodeLock.Public().Verifier()}, trusted)

	// Control's answer to the first register: the old signature, to be re-signed.
	resignResponse := tailcfg.RegisterResponse{
		User:              tailcfg.User{ID: 1},
		Login:             tailcfg.Login{ID: 2},
		MachineAuthorized: true,
		NodeKeySignature:  oldSig,
	}
	plainResponse := tailcfg.RegisterResponse{
		User:              tailcfg.User{ID: 1},
		Login:             tailcfg.Login{ID: 2},
		MachineAuthorized: true,
	}

	// The second doLogin (direct.go:742-746, :762-772).
	resigned, err := tka.ResignNKS(nodeLock, newKey, oldSig)
	if err != nil {
		panic(err)
	}
	request := tailcfg.RegisterRequest{
		Version:          1,
		OldNodeKey:       oldKey,
		NodeKey:          newKey,
		NLKey:            nodeLock.Public(),
		NodeKeySignature: resigned,
	}

	// The old signature cut short by one and by two bytes, so that its base64 ends in padding.
	var paddedRequests []string
	for _, cut := range []int{1, 2} {
		paddedRequests = append(paddedRequests, marshal(tailcfg.RegisterRequest{
			NodeKeySignature: oldSig[:len(oldSig)-cut],
		}))
	}

	out := map[string]any{
		"source":                 "tailscale.com v1.106.0 tka + encoding/json of tailcfg.Register{Request,Response} (tests/vectors/gen/register_resign)",
		"node_lock_key_seed_hex": hex.EncodeToString(seed("node-lock")),
		"old_node_key_seed_hex":  hex.EncodeToString(seed("old")),
		"new_node_key_seed_hex":  hex.EncodeToString(seed("new")),
		"old_node_key":           oldKey.String(),
		"new_node_key":           newKey.String(),
		"old_signature_hex":      hex.EncodeToString(oldSig),
		"resigned_hex":           hex.EncodeToString(resigned),
		"resign_response":        marshal(resignResponse),
		"plain_response":         marshal(plainResponse),
		"resigned_request":       marshal(request),
		"padded_requests":        paddedRequests,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
