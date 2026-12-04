//go:build geiserx_wg_hybrid

// Hybrid post-quantum WireGuard handshake vectors (Noise_IKhfs+psk2_25519+MLKEM768) for ts_tunnel.
//
// This file is NOT part of the tsr19kgen module. gen.sh copies it into package `device` of a
// scratch copy of tailscale/wireguard-go a8c4fbf and runs it there, so every byte below comes
// from wireguard-go's own CreateMessageInitiation / ConsumeMessageInitiation /
// CreateMessageResponse / ConsumeMessageResponse / marshal / AddMacs / BeginSymmetricSession,
// not from a reimplementation.
//
// Determinism: cryptotest.SetGlobalRandom fixes crypto/rand (ephemerals, the ML-KEM key and
// encapsulation randomness, session indices), and running inside a synctest bubble fixes
// time.Now, which is the only other input (the TAI64N timestamp).
package device

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"testing"
	"testing/cryptotest"
	"testing/synctest"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

type geiserxCase struct {
	Name                      string `json:"name"`
	Hybrid                    bool   `json:"hybrid"`
	Retry                     bool   `json:"retry"`
	InitiatorStaticPrivate    string `json:"initiator_static_private"`
	ResponderStaticPrivate    string `json:"responder_static_private"`
	Psk                       string `json:"psk"`
	InitiatorEphemeralPrivate string `json:"initiator_ephemeral_private"`
	KemSeed                   string `json:"kem_seed"`
	Timestamp                 string `json:"timestamp"`
	InitiatorIndex            uint32 `json:"initiator_index"`
	ResponderIndex            uint32 `json:"responder_index"`
	ResponderEphemeralPrivate string `json:"responder_ephemeral_private"`
	Initiation                string `json:"initiation"`
	Response                  string `json:"response"`
	ChainingKey               string `json:"chaining_key"`
	KeyInitiatorToResponder   string `json:"key_initiator_to_responder"`
	KeyResponderToInitiator   string `json:"key_responder_to_initiator"`
	Payload                   string `json:"payload"`
	TransportI2R              string `json:"transport_initiator_to_responder"`
	TransportR2I              string `json:"transport_responder_to_initiator"`
}

type geiserxVectors struct {
	Source                string        `json:"source"`
	GoVersion             string        `json:"go_version"`
	HybridInitialChainKey string        `json:"hybrid_initial_chain_key"`
	HybridInitialHash     string        `json:"hybrid_initial_hash"`
	Cases                 []geiserxCase `json:"cases"`
}

func geiserxDevice(t *testing.T, fill byte) *Device {
	var sk NoisePrivateKey
	for i := range sk {
		sk[i] = fill
	}
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""))
	if err := dev.SetPrivateKey(sk); err != nil {
		t.Fatal(err)
	}
	return dev
}

// geiserxTransport seals payload as a WireGuard transport message (counter 0) with a keypair's
// send AEAD.
func geiserxTransport(kp *Keypair, receiver uint32, payload []byte) []byte {
	msg := make([]byte, MessageTransportHeaderSize, MessageTransportHeaderSize+len(payload)+16)
	binary.LittleEndian.PutUint32(msg[0:], MessageTransportType)
	binary.LittleEndian.PutUint32(msg[4:], receiver)
	binary.LittleEndian.PutUint64(msg[8:], 0)
	var nonce [12]byte
	return kp.send.Seal(msg, nonce[:], payload, nil)
}

func geiserxRun(t *testing.T, name string, hybrid, retry bool, psk NoisePresharedKey) geiserxCase {
	dev1 := geiserxDevice(t, 0x01) // initiator
	dev2 := geiserxDevice(t, 0x02) // responder
	defer dev1.Close()
	defer dev2.Close()

	peerR, err := dev1.NewPeer(dev2.staticIdentity.publicKey) // dev1's view of the responder
	if err != nil {
		t.Fatal(err)
	}
	peerI, err := dev2.NewPeer(dev1.staticIdentity.publicKey) // dev2's view of the initiator
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*Peer{peerR, peerI} {
		p.SetHybridHandshake(hybrid)
		p.SetPresharedKey(psk)
		p.Start()
	}

	// Initiation, as SendHandshakeInitiation builds it (send.go): the retry bit only on hybrid.
	msg1, err := dev1.CreateMessageInitiation(peerR)
	if err != nil {
		t.Fatal(err)
	}
	if msg1.HasKEM {
		msg1.IsRetry = retry
	}
	size1 := MessageInitiationSize
	if msg1.HasKEM {
		size1 = MessageHybridInitiationSize
	}
	init := make([]byte, size1)
	if err := msg1.marshal(init); err != nil {
		t.Fatal(err)
	}
	peerR.cookieGenerator.AddMacs(init)
	initEph := peerR.handshake.localEphemeral
	var kemSeed []byte
	if peerR.handshake.localKEM != nil {
		kemSeed = peerR.handshake.localKEM.Bytes()
	}

	// Responder consumes the bytes as received (receive.go: CheckMAC1, unmarshal, consume).
	if !dev2.cookieChecker.CheckMAC1(init) {
		t.Fatal("mac1")
	}
	var in1 MessageInitiation
	if err := in1.unmarshal(init); err != nil {
		t.Fatal(err)
	}
	if dev2.ConsumeMessageInitiation(&in1, &initAwareEP{}) != peerI {
		t.Fatal("consume initiation")
	}
	timestamp := peerI.handshake.lastTimestamp

	// Response, as SendHandshakeResponse builds it: echo the retry bit only on hybrid.
	msg2, err := dev2.CreateMessageResponse(peerI)
	if err != nil {
		t.Fatal(err)
	}
	if msg2.HasKEM {
		msg2.IsRetry = in1.IsRetry
	}
	size2 := MessageResponseSize
	if msg2.HasKEM {
		size2 = MessageHybridResponseSize
	}
	resp := make([]byte, size2)
	if err := msg2.marshal(resp); err != nil {
		t.Fatal(err)
	}
	peerI.cookieGenerator.AddMacs(resp)
	respEph := peerI.handshake.localEphemeral
	ck := peerI.handshake.chainKey

	if !dev1.cookieChecker.CheckMAC1(resp) {
		t.Fatal("mac1 response")
	}
	var in2 MessageResponse
	if err := in2.unmarshal(resp); err != nil {
		t.Fatal(err)
	}
	if p, _ := dev1.ConsumeMessageResponse(&in2); p != peerR {
		t.Fatal("consume response")
	}
	if peerR.handshake.chainKey != ck {
		t.Fatal("chaining keys differ")
	}
	// Split exactly as BeginSymmetricSession does.
	var i2r, r2i [32]byte
	KDF2(&i2r, &r2i, ck[:], nil)
	if err := peerI.BeginSymmetricSession(); err != nil {
		t.Fatal(err)
	}
	if err := peerR.BeginSymmetricSession(); err != nil {
		t.Fatal(err)
	}

	payload := []byte("geiserx hybrid!!")
	return geiserxCase{
		Name:                      name,
		Hybrid:                    hybrid,
		Retry:                     in1.IsRetry,
		InitiatorStaticPrivate:    hex.EncodeToString(dev1.staticIdentity.privateKey[:]),
		ResponderStaticPrivate:    hex.EncodeToString(dev2.staticIdentity.privateKey[:]),
		Psk:                       hex.EncodeToString(psk[:]),
		InitiatorEphemeralPrivate: hex.EncodeToString(initEph[:]),
		KemSeed:                   hex.EncodeToString(kemSeed),
		Timestamp:                 hex.EncodeToString(timestamp[:]),
		InitiatorIndex:            msg1.Sender,
		ResponderIndex:            msg2.Sender,
		ResponderEphemeralPrivate: hex.EncodeToString(respEph[:]),
		Initiation:                hex.EncodeToString(init),
		Response:                  hex.EncodeToString(resp),
		ChainingKey:               hex.EncodeToString(ck[:]),
		KeyInitiatorToResponder:   hex.EncodeToString(i2r[:]),
		KeyResponderToInitiator:   hex.EncodeToString(r2i[:]),
		Payload:                   hex.EncodeToString(payload),
		TransportI2R:              hex.EncodeToString(geiserxTransport(peerR.keypairs.Current(), msg2.Sender, payload)),
		TransportR2I:              hex.EncodeToString(geiserxTransport(peerI.keypairs.next.Load(), msg1.Sender, payload)),
	}
}

func TestGeiserXHybridVectors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cryptotest.SetGlobalRandom(t, 58)
		var psk NoisePresharedKey
		for i := range psk {
			psk[i] = 0x05
		}
		v := geiserxVectors{
			Source:                "github.com/tailscale/wireguard-go@" + os.Getenv("WG_GO_REV"),
			GoVersion:             runtime.Version(),
			HybridInitialChainKey: hex.EncodeToString(HybridInitialChainKey[:]),
			HybridInitialHash:     hex.EncodeToString(HybridInitialHash[:]),
			Cases: []geiserxCase{
				geiserxRun(t, "hybrid_zero_psk", true, false, NoisePresharedKey{}),
				geiserxRun(t, "hybrid_psk", true, false, psk),
				geiserxRun(t, "classic_zero_psk", false, false, NoisePresharedKey{}),
				geiserxRun(t, "hybrid_retry", true, true, NoisePresharedKey{}),
			},
		}
		out, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, '\n')
		path := os.Getenv("GEISERX_WG_HYBRID_OUT")
		if path == "" {
			t.Fatal("GEISERX_WG_HYBRID_OUT is not set")
		}
		if err := os.WriteFile(path, out, 0o644); err != nil {
			t.Fatal(err)
		}
	})
}
