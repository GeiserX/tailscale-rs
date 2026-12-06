package main

// Emits the tka.ResignNKS golden: for fixed keys, the BLAKE2s-256 digest of the old signature
// and of the re-signed one that the real tailscale.com/tka ResignNKS returns (pinned v1.100.0;
// ResignNKS and maybeTrimRotationSignatureChain are unchanged in v1.106.0 apart from the
// NLPrivate -> TLPrivate rename). Ed25519 signing is deterministic, so the Rust ts_tka
// resign_nks must reproduce the same bytes from the same inputs. Each case also records whether Go's
// own signature decoder (NodeKeySignature.Unserialize, which allows 16 nested levels) accepts the
// re-signed bytes: the two cases with a signature that names no node key do not. (Backs ts_tka
// `resign_nks_matches_go_golden`.)
//
// Inputs, mirroring Go's TestResignNKS with fixed keys:
//   - the trusted key is ed25519 seed 0x01 x32; the node's tailnet-lock key is seed 0x02 x32;
//   - node keys are in their binary form ("np" + 32 bytes, as Go's test marshals them): the
//     original key is 0x30 x32, and nodeKeys[i] is (0x40+i) x32;
//   - the direct signature certifies the original key, with WrappingPubkey = the tailnet-lock key;
//   - mkSig(ids...) wraps it in one rotation per id, signed by the tailnet-lock key;
//   - "credential-root-15-keys" wraps 15 rotations around a SigCredential (KeyID = the trusted key,
//     WrappingPubkey = the tailnet-lock key) instead of the direct signature;
//   - "empty-pubkey-15-keys" is mkSig(seq(15)...) with no Pubkey on rotation 7;
//   - the new node key is 0x90 x32, except in "same-key" (the old signature's own key) and
//     "repeated" (32 successive re-signs, step j using (0xc0+j) x32, starting from the direct one).
//
// Run from tests/vectors/gen: go run ./tka_resign > ../../../ts_tka/tests/data/tka_resign_nks_golden.json

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"

	"go4.org/mem"
	"golang.org/x/crypto/blake2s"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

func fill(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func nodePub(b byte) key.NodePublic { return key.NodePublicFromRaw32(mem.B(fill(b))) }

// nodeBin is a node key in the form signatures carry it (NodePublic.MarshalBinary: "np" + key).
func nodeBin(b byte) []byte {
	out, err := nodePub(b).MarshalBinary()
	if err != nil {
		panic(err)
	}
	return out
}

func digest(b []byte) string {
	d := blake2s.Sum256(b)
	return hex.EncodeToString(d[:])
}

type golden struct {
	Desc       string `json:"desc"`
	OldDigest  string `json:"old_blake2s_hex"`
	NewNodeKey string `json:"new_node_key_hex"`
	OutDigest  string `json:"out_blake2s_hex"`
	OutLen     int    `json:"out_len"`
	OutHex     string `json:"out_hex"`
	GoDecodes  bool   `json:"out_go_decodes"`
}

// decodes reports whether Go's signature decoder accepts sig.
func decodes(sig tkatype.MarshaledSignature) bool {
	var s tka.NodeKeySignature
	return s.Unserialize(sig) == nil
}

func main() {
	authPriv := ed25519.NewKeyFromSeed(fill(0x01))
	authPub := authPriv.Public().(ed25519.PublicKey)
	var tlPriv key.NLPrivate
	if err := tlPriv.UnmarshalText([]byte("nlpriv:" + hex.EncodeToString(ed25519.NewKeyFromSeed(fill(0x02))))); err != nil {
		panic(err)
	}

	directSig := tka.NodeKeySignature{
		SigKind:        tka.SigDirect,
		KeyID:          authPub,
		Pubkey:         nodeBin(0x30),
		WrappingPubkey: tlPriv.Public().Verifier(),
	}
	h := directSig.SigHash()
	directSig.Signature = ed25519.Sign(authPriv, h[:])

	// chain wraps base in one rotation per id, over nodeBin(0x40 + id); the rotation for id noKey
	// names no node key (-1: every rotation names one).
	chain := func(base tka.NodeKeySignature, noKey int, ids ...int) tkatype.MarshaledSignature {
		sig := &base
		for _, i := range ids {
			var pub []byte
			if i != noKey {
				pub = nodeBin(byte(0x40 + i))
			}
			sig = &tka.NodeKeySignature{SigKind: tka.SigRotation, Pubkey: pub, Nested: sig}
			h := sig.SigHash()
			var err error
			if sig.Signature, err = tlPriv.SignNKS(h); err != nil {
				panic(err)
			}
		}
		return sig.Serialize()
	}
	mkSig := func(ids ...int) tkatype.MarshaledSignature { return chain(directSig, -1, ids...) }
	seq := func(n int) []int {
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out
	}

	var out []golden
	add := func(desc string, old tkatype.MarshaledSignature, newKey byte) {
		got, err := tka.ResignNKS(tlPriv, nodePub(newKey), old)
		if err != nil {
			panic(err)
		}
		out = append(out, golden{desc, digest(old), hex.EncodeToString(nodeBin(newKey)), digest(got), len(got), hex.EncodeToString(got), decodes(got)})
	}
	add("first-rotation", directSig.Serialize(), 0x90)
	add("second-rotation", mkSig(0), 0x90)
	add("no-trim-at-15-keys", mkSig(seq(14)...), 0x90)
	add("truncate-chain", mkSig(seq(15)...), 0x90)
	add("same-key", mkSig(0), 0x40)

	// A credential-rooted chain: the credential names no node key, so 15 rotations over it name 15
	// keys and are not trimmed. The re-signed chain is 17 maps deep, past the decoder's limit.
	credSig := tka.NodeKeySignature{SigKind: tka.SigCredential, KeyID: authPub, WrappingPubkey: tlPriv.Public().Verifier()}
	h = credSig.SigHash()
	credSig.Signature = ed25519.Sign(authPriv, h[:])
	add("credential-root-15-keys", chain(credSig, -1, seq(15)...), 0x90)

	// The trim skips any signature that names no node key, not only a credential: 15 rotations
	// over the direct signature, one with no Pubkey, name 15 keys and are not trimmed either, and
	// the re-signed chain is again 17 maps deep.
	add("empty-pubkey-15-keys", chain(directSig, 7, seq(15)...), 0x90)

	sig := directSig.Serialize()
	for j := 0; j < 32; j++ {
		var err error
		if sig, err = tka.ResignNKS(tlPriv, nodePub(byte(0xc0+j)), sig); err != nil {
			panic(err)
		}
	}
	out = append(out, golden{"repeated", digest(directSig.Serialize()), hex.EncodeToString(nodeBin(0xc0 + 31)), digest(sig), len(sig), hex.EncodeToString(sig), decodes(sig)})

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
