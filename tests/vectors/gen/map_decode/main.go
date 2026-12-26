//go:build geiserx_map_decode

// Emits ts_control/testdata/map_decode.json: which control messages Go's decoder accepts.
//
// For each message type it fills every field, puts each JSON value of a fixed list at each path of
// the message in turn, and records whether encoding/json decodes the result into the tailcfg type.
// "accepts" maps the path (a JSON pointer) to one character per value: 1 for accepted, 0 for refused.
//
// gen.sh copies this file into a copy of tailscale.com v1.106.8 and runs it there.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/opt"
)

var values = []string{
	`null`, `""`, `"unknown"`, `"a \u0026 \"b\"\n"`, `"\ud800"`,
	`0`, `-1`, `256`, `70000`, `5000000000`, `9223372036854775807`, `9223372036854775808`,
	`1.5`, `-2.5`, `1e300`, `true`, `[]`, `{}`, `[null]`, `{"k":null}`,
	`"1.2.3.4"`, `"1.2.3.4/24"`, `"1.2.3.4/024"`, `"1.2.3.4:80"`, `"fe80::1"`,
	`"fe80::1%eth0"`, `"[fe80::1%eth0]:1"`, `"fe80::1%eth0/64"`,
	`"2020-01-02T03:04:05Z"`, `"2020-01-02 03:04:05Z"`, `"2020-01-02T03:04:60Z"`,
	`"0001-01-01T00:00:00Z"`, `"AAE="`, `"AAF="`, `"AAE"`, `"/w=="`,
	`"127.3.3.40:0"`, `"127.3.3.40:70000"`, `"127.3.3.40:x"`,
}

func raw32() mem.RO { return mem.B(bytes.Repeat([]byte{7}, 32)) }

func machineKey() (k key.MachinePublic) {
	if err := k.UnmarshalText([]byte("mkey:" + strings.Repeat("07", 32))); err != nil {
		panic(err)
	}
	return k
}

var when = time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)

// fill sets every exported field below v, with one element in each slice and map.
func fill(v reflect.Value) {
	switch p := v.Addr().Interface().(type) {
	case *netip.Addr:
		*p = netip.MustParseAddr("100.64.0.1")
		return
	case *netip.AddrPort:
		*p = netip.MustParseAddrPort("192.0.2.1:41641")
		return
	case *netip.Prefix:
		*p = netip.MustParsePrefix("100.64.0.1/32")
		return
	case *time.Time:
		*p = when
		return
	case *key.NodePublic:
		*p = key.NodePublicFromRaw32(raw32())
		return
	case *key.DiscoPublic:
		*p = key.DiscoPublicFromRaw32(raw32())
		return
	case *key.MachinePublic:
		*p = machineKey()
		return
	case *opt.Bool:
		*p = opt.NewBool(true)
		return
	case *tailcfg.RawMessage:
		*p = `{"a":1}`
		return
	case *tailcfg.HostinfoView:
		hi := new(tailcfg.Hostinfo)
		fill(reflect.ValueOf(hi).Elem())
		*p = hi.View()
		return
	case *[]byte:
		*p = []byte("GET /echo HTTP/1.1\r\n\r\n")
		return
	case *tailcfg.FilterRule:
		p.SrcIPs = []string{"100.64.0.0/10"}
		p.DstPorts = []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRange{First: 1, Last: 2}}}
		p.IPProto = []int{6}
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			switch f := v.Type().Field(i); {
			case f.Name == "DisablementSecret", f.Name == "RotationPubkey":
				// Short, because secret scanners take a long value under such a name for a real secret.
				v.Field(i).SetBytes([]byte{3})
			case f.IsExported():
				fill(v.Field(i))
			}
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.Map:
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(k)
		fill(e)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(k, e)
	case reflect.String:
		v.SetString("text")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int32, reflect.Int64:
		v.SetInt(3)
	case reflect.Uint8, reflect.Uint16, reflect.Uint64:
		v.SetUint(3)
	case reflect.Float64:
		v.SetFloat(1.5)
	default:
		panic(fmt.Sprintf("no value for %v", v.Type()))
	}
}

func mapResponse() any {
	r := new(tailcfg.MapResponse)
	fill(reflect.ValueOf(r).Elem())
	p := r.Peers[0]
	p.ID, p.StableID, p.Name = 2, "peer", "peer.example.ts.net."
	p.LegacyDERPString = "127.3.3.40:3"
	// The peer stands for all three uses of tailcfg.Node.
	r.Node = &tailcfg.Node{ID: 1, StableID: "self", Name: "self.example.ts.net."}
	r.PeersChanged = nil
	r.PingRequest.URL = "https://control.example/ping"
	r.PingRequest.Types = "c2n"
	r.DNSConfig.Resolvers[0].Addr = "192.0.2.53"
	r.DNSConfig.ExtraRecords[0].Type = "A"
	r.DNSConfig.ExtraRecords[0].Value = "192.0.2.80"
	// One rule of each kind.
	r.PacketFilter = append(r.PacketFilter, tailcfg.FilterRule{
		SrcIPs: []string{"100.64.0.0/10"},
		CapGrant: []tailcfg.CapGrant{{
			Dsts:   []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
			Caps:   []tailcfg.PeerCapability{"example.com/cap/a"},
			CapMap: tailcfg.PeerCapMap{"example.com/cap/b": {`{"a":1}`}},
		}},
	})
	return r
}

func filled(v any) any {
	fill(reflect.ValueOf(v).Elem())
	return v
}

// paths calls f with the JSON pointer of each value in doc and a function that replaces it.
func paths(doc any, at string, set func(any), f func(string, func(any))) {
	escape := strings.NewReplacer("~", "~0", "/", "~1").Replace
	switch d := doc.(type) {
	case map[string]any:
		for k, v := range d {
			replace := func(n any) { d[k] = n }
			f(at+"/"+escape(k), replace)
			replace(v)
			paths(v, at+"/"+escape(k), replace, f)
		}
	case []any:
		for i, v := range d {
			replace := func(n any) { d[i] = n }
			f(at+"/"+strconv.Itoa(i), replace)
			replace(v)
			paths(v, at+"/"+strconv.Itoa(i), replace, f)
		}
	}
}

func main() {
	type message struct {
		Doc     json.RawMessage   `json:"doc"`
		Accepts map[string]string `json:"accepts"`
	}
	messages := map[string]message{}
	for _, msg := range []any{
		mapResponse(),
		filled(new(tailcfg.RegisterResponse)),
		filled(new(tailcfg.SSHAction)),
		filled(new(tailcfg.TokenResponse)),
		filled(new(tailcfg.WebClientAuthResponse)),
		filled(new(tailcfg.TKAInitBeginResponse)),
		filled(new(tailcfg.TKABootstrapResponse)),
		filled(new(tailcfg.TKASyncOfferResponse)),
		filled(new(tailcfg.TKASyncSendResponse)),
		filled(new(tailcfg.TKASignaturesUsingKeyResponse)),
	} {
		typ := reflect.TypeOf(msg).Elem()
		doc, err := json.Marshal(msg)
		if err != nil {
			panic(err)
		}
		var tree any
		if err := json.Unmarshal(doc, &tree); err != nil {
			panic(err)
		}
		accepts := map[string]string{}
		paths(tree, "", nil, func(at string, replace func(any)) {
			var verdicts strings.Builder
			for _, v := range values {
				replace(json.RawMessage(v))
				mutated, err := json.Marshal(tree)
				if err != nil {
					panic(err)
				}
				if json.Unmarshal(mutated, reflect.New(typ).Interface()) == nil {
					verdicts.WriteByte('1')
				} else {
					verdicts.WriteByte('0')
				}
			}
			accepts[at] = verdicts.String()
		})
		messages[typ.Name()] = message{doc, accepts}
	}
	out, err := json.MarshalIndent(map[string]any{"values": raws(), "messages": messages}, "", " ")
	if err != nil {
		panic(err)
	}
	os.Stdout.Write(append(out, '\n'))
}

// raws holds each value as a string of JSON text, so that nothing rewrites its escapes.
func raws() []string { return values }
