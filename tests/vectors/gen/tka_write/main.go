//go:build geiserx_tka_write

// Emits ts_tka/tests/data/tka_write_golden.json: deterministic CBOR and JSON wire vectors
// produced directly by Go tailscale.com v1.106.0 for TKA write operations (`tka.Create`,
// `UpdateBuilder.AddKey`, `UpdateBuilder.RemoveKey`, `Authority.MakeRetroactiveRevocation`,
// `NodeKeySignature` Direct with `WrappingPubkey`, and `TKASignaturesUsingKeyRequest`/`Response`).
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tka"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

type signer25519 ed25519.PrivateKey

func (s signer25519) SignAUM(sigHash tkatype.AUMSigHash) ([]tkatype.Signature, error) {
	priv := ed25519.PrivateKey(s)
	pub := priv.Public().(ed25519.PublicKey)
	return []tkatype.Signature{{
		KeyID:     tkatype.KeyID(pub),
		Signature: ed25519.Sign(priv, sigHash[:]),
	}}, nil
}

func keyFromSeed(b byte, votes uint) (ed25519.PrivateKey, tka.Key) {
	var seed [32]byte
	for i := range seed {
		seed[i] = b
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv, tka.Key{
		Kind:   tka.Key25519,
		Public: priv.Public().(ed25519.PublicKey),
		Votes:  votes,
	}
}

type goldenVectors struct {
	GoVersion        string `json:"go_version"`
	GenesisCbor      string `json:"genesis_cbor"`
	AddKeyCbor       string `json:"add_key_cbor"`
	RevocationCbor   string `json:"revocation_cbor"`
	RemoveKeyCbor    string `json:"remove_key_cbor"`
	NksRotCbor       string `json:"nks_rot_cbor"`
	AffectedReqJSON  string `json:"affected_req_json"`
	AffectedRespJSON string `json:"affected_resp_json"`
}

func main() {
	priv1, k1 := keyFromSeed(1, 2)
	_, k2 := keyFromSeed(2, 1)
	priv3, k3 := keyFromSeed(3, 1)

	dval := tka.DisablementKDF([]byte("secret"))
	storage := tka.ChonkMem()
	a, genesis, err := tka.Create(storage, tka.State{
		Keys:              []tka.Key{k1, k3},
		DisablementValues: [][]byte{dval},
		StateID1:          101,
		StateID2:          202,
	}, signer25519(priv1))
	if err != nil {
		panic(err)
	}

	b := a.NewUpdater(signer25519(priv1))
	if err := b.AddKey(k2); err != nil {
		panic(err)
	}
	addAums, err := b.Finalize(storage)
	if err != nil {
		panic(err)
	}
	if err := a.Inform(storage, addAums); err != nil {
		panic(err)
	}

	rev, err := a.MakeRetroactiveRevocation(storage, []tkatype.KeyID{k2.MustID()}, k1.MustID(), tka.AUMHash{})
	if err != nil {
		panic(err)
	}
	s1, err := signer25519(priv1).SignAUM(rev.SigHash())
	if err != nil {
		panic(err)
	}
	s3, err := signer25519(priv3).SignAUM(rev.SigHash())
	if err != nil {
		panic(err)
	}
	rev.Signatures = append(s1, s3...)

	b2 := a.NewUpdater(signer25519(priv1))
	if err := b2.RemoveKey(k2.MustID()); err != nil {
		panic(err)
	}
	remAums, err := b2.Finalize(storage)
	if err != nil {
		panic(err)
	}

	var nkBytes [32]byte
	for i := range nkBytes {
		nkBytes[i] = 0x11
	}
	rotPriv, _ := keyFromSeed(9, 1)
	rotPub := rotPriv.Public().(ed25519.PublicKey)
	pubkeyBin := append([]byte("np"), nkBytes[:]...)
	nks := tka.NodeKeySignature{
		SigKind:        tka.SigDirect,
		KeyID:          k1.MustID(),
		Pubkey:         pubkeyBin,
		WrappingPubkey: rotPub,
	}
	h := nks.SigHash()
	nks.Signature = ed25519.Sign(priv1, h[:])

	var rawNK [32]byte
	for i := range rawNK {
		rawNK[i] = 5
	}
	req := tailcfg.TKASignaturesUsingKeyRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: key.NodePublicFromRaw32(mem.B(rawNK[:])),
		KeyID:   tkatype.KeyID{1, 2, 3},
	}
	reqJSON, err := json.Marshal(req)
	if err != nil {
		panic(err)
	}
	resp := tailcfg.TKASignaturesUsingKeyResponse{
		Signatures: []tkatype.MarshaledSignature{{1, 2, 3}, {0xff}},
	}
	respJSON, err := json.Marshal(resp)
	if err != nil {
		panic(err)
	}

	out := goldenVectors{
		GoVersion:        "tailscale.com v1.106.0",
		GenesisCbor:      hex.EncodeToString(genesis.Serialize()),
		AddKeyCbor:       hex.EncodeToString(addAums[0].Serialize()),
		RevocationCbor:   hex.EncodeToString(rev.Serialize()),
		RemoveKeyCbor:    hex.EncodeToString(remAums[0].Serialize()),
		NksRotCbor:       hex.EncodeToString(nks.Serialize()),
		AffectedReqJSON:  string(reqJSON),
		AffectedRespJSON: string(respJSON),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
