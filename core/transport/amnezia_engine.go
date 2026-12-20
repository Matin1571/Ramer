package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func isWireguardEngineMode(mode string) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "wireguard" || m == "wg" || m == "amneziawg" || m == "awg"
}

type awgHeaderRange struct {
	min uint32
	max uint32
	set bool
}

func (r awgHeaderRange) matches(v uint32) bool {
	if !r.set {
		return false
	}
	return v >= r.min && v <= r.max
}

func (r awgHeaderRange) pick() uint32 {
	if !r.set {
		return 0
	}
	if r.max <= r.min {
		return r.min
	}
	span := uint64(r.max-r.min) + 1
	var b [4]byte
	_, _ = rand.Read(b[:])
	off := uint32(uint64(binary.LittleEndian.Uint32(b[:])) % span)
	return r.min + off
}

func parseAwgHeaderRange(raw string) awgHeaderRange {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return awgHeaderRange{}
	}
	if idx := strings.Index(clean, "-"); idx > 0 {
		loStr := strings.TrimSpace(clean[:idx])
		hiStr := strings.TrimSpace(clean[idx+1:])
		lo, err1 := strconv.ParseUint(loStr, 10, 32)
		hi, err2 := strconv.ParseUint(hiStr, 10, 32)
		if err1 == nil && err2 == nil && lo > 0 && hi >= lo {
			return awgHeaderRange{min: uint32(lo), max: uint32(hi), set: true}
		}
	}
	v, err := strconv.ParseUint(clean, 10, 32)
	if err == nil && v > 0 {
		return awgHeaderRange{min: uint32(v), max: uint32(v), set: true}
	}
	return awgHeaderRange{}
}

func decodeWgKeyToHex(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", errors.New("empty wireguard key")
	}
	if len(clean) == 64 {
		if b, err := hex.DecodeString(clean); err == nil && len(b) == 32 {
			return strings.ToLower(clean), nil
		}
	}
	candidates := []string{
		clean,
		strings.ReplaceAll(strings.ReplaceAll(clean, "-", "+"), "_", "/"),
	}
	for _, cand := range candidates {
		padded := cand
		if rem := len(padded) % 4; rem != 0 {
			padded += strings.Repeat("=", 4-rem)
		}
		if b, err := base64.StdEncoding.DecodeString(padded); err == nil && len(b) == 32 {
			return hex.EncodeToString(b), nil
		}
		if b, err := base64.RawStdEncoding.DecodeString(cand); err == nil && len(b) == 32 {
			return hex.EncodeToString(b), nil
		}
	}
	return "", errors.New("invalid 32-byte wireguard key")
}

// buildAwgCpsPacket converts an AmneziaWG v1.5 CPS template (e.g. "<b 0xc000...><c><r 16><t>") into UDP bytes.
func buildAwgCpsPacket(spec string, counter uint32) []byte {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil
	}
	// Plain hex string fallback
	if !strings.Contains(s, "<") {
		cleanHex := strings.TrimPrefix(strings.ToLower(s), "0x")
		if b, err := hex.DecodeString(cleanHex); err == nil && len(b) > 0 {
			return b
		}
		return []byte(s)
	}
	out := make([]byte, 0, 128)
	i := 0
	for i < len(s) {
		if s[i] != '<' {
			i++
			continue
		}
		end := strings.IndexByte(s[i:], '>')
		if end < 0 {
			break
		}
		tag := strings.TrimSpace(s[i+1 : i+end])
		i += end + 1
		switch {
		case strings.HasPrefix(tag, "b "):
			hexStr := strings.TrimPrefix(strings.TrimSpace(tag[2:]), "0x")
			hexStr = strings.TrimPrefix(hexStr, "0X")
			if len(hexStr)%2 == 1 {
				hexStr = "0" + hexStr
			}
			if b, err := hex.DecodeString(hexStr); err == nil {
				out = append(out, b...)
			}
		case strings.HasPrefix(tag, "r "):
			sz, _ := strconv.Atoi(strings.TrimSpace(tag[2:]))
			if sz > 0 && sz <= 1400 {
				rb := make([]byte, sz)
				_, _ = rand.Read(rb)
				out = append(out, rb...)
			}
		case strings.HasPrefix(tag, "rc "):
			sz, _ := strconv.Atoi(strings.TrimSpace(tag[3:]))
			if sz > 0 && sz <= 1400 {
				rb := make([]byte, sz)
				_, _ = rand.Read(rb)
				for idx := range rb {
					rb[idx] = 'a' + (rb[idx] % 26)
				}
				out = append(out, rb...)
			}
		case tag == "c":
			var cb [4]byte
			binary.BigEndian.PutUint32(cb[:], counter)
			out = append(out, cb[:]...)
		case tag == "t":
			var tb [4]byte
			binary.BigEndian.PutUint32(tb[:], uint32(time.Now().Unix()))
			out = append(out, tb[:]...)
		}
	}
	return out
}

type amneziaWgConfig struct {
	PrivateKey    string
	PeerPublicKey string
	PresharedKey  string
	Endpoint      string
	LocalAddrs    []netip.Addr
	DNSAddrs      []netip.Addr
	MTU           int
	Reserved      [3]byte
	Jc            int
	Jmin          int
	Jmax          int
	S1            int
	S2            int
	H1            awgHeaderRange
	H2            awgHeaderRange
	H3            awgHeaderRange
	H4            awgHeaderRange
	CpsSpecs      []string
	IsAmnezia     bool
}

func parseCidrAddrOnly(raw string) (netip.Addr, bool) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return netip.Addr{}, false
	}
	if idx := strings.Index(clean, "/"); idx > 0 {
		clean = clean[:idx]
	}
	addr, err := netip.ParseAddr(strings.Trim(clean, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

func resolveEndpointHostToIPPort(rawEP string) string {
	ep := strings.TrimSpace(rawEP)
	if ep == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return ep
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if net.ParseIP(cleanHost) != nil {
		return net.JoinHostPort(cleanHost, port)
	}
	if resolved := resolveHostnameIPv4WithFallback(cleanHost); resolved != "" {
		return net.JoinHostPort(resolved, port)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip", cleanHost); err == nil && len(ips) > 0 {
		return net.JoinHostPort(ips[0].String(), port)
	}
	return ep
}

func buildAmneziaConfigFromProfile(prof ClientProfile) (*amneziaWgConfig, error) {
	priv := strings.TrimSpace(prof.WgPrivateKey)
	pub := strings.TrimSpace(prof.WgPeerPublicKey)
	psk := strings.TrimSpace(prof.WgPresharedKey)
	ep := strings.TrimSpace(prof.WgEndpoint)
	localIPStr := strings.TrimSpace(prof.WgLocalIP)
	dnsStr := strings.TrimSpace(prof.WgDNS)
	mtu := prof.WgMTU
	reserved := prof.WgReserved

	jc := prof.AwgJc
	jmin := prof.AwgJmin
	jmax := prof.AwgJmax
	s1 := prof.AwgS1
	s2 := prof.AwgS2
	h1 := prof.AwgH1
	h2 := prof.AwgH2
	h3 := prof.AwgH3
	h4 := prof.AwgH4
	cpsSpecs := make([]string, 0, 5)
	for _, spec := range []string{prof.AwgI1, prof.AwgI2, prof.AwgI3, prof.AwgI4, prof.AwgI5} {
		if tr := strings.TrimSpace(spec); tr != "" {
			cpsSpecs = append(cpsSpecs, tr)
		}
	}

	// Fallback: extract WireGuard parameters from prof.XrayConfigJSON outbound if direct fields are empty.
	if (priv == "" || pub == "" || ep == "") && strings.TrimSpace(prof.XrayConfigJSON) != "" {
		if cfgMap, ok := unwrapCustomXrayConfigMap(prof.XrayConfigJSON); ok && cfgMap != nil {
			if outbounds, okOut := cfgMap["outbounds"].([]any); okOut {
				for _, obRaw := range outbounds {
					ob, okOb := obRaw.(map[string]any)
					if !okOb || ob == nil {
						continue
					}
					proto, _ := ob["protocol"].(string)
					obType, _ := ob["type"].(string)
					isSingboxWg := strings.EqualFold(obType, "wireguard") || strings.EqualFold(obType, "amneziawg")
					if !strings.EqualFold(proto, "wireguard") && !strings.EqualFold(proto, "amneziawg") && !isSingboxWg {
						continue
					}
					settings, _ := ob["settings"].(map[string]any)
					if settings == nil && isSingboxWg {
						settings = ob
					}
					if settings == nil {
						continue
					}
					if priv == "" {
						priv, _ = settings["secretKey"].(string)
						if priv == "" {
							priv, _ = settings["private_key"].(string)
						}
					}
					if mtu <= 0 {
						mtu = jsonToInt(settings["mtu"], 1280)
					}
					if localIPStr == "" {
						addrRaw := settings["address"]
						if addrRaw == nil {
							addrRaw = settings["local_address"]
						}
						if addrs, okA := addrRaw.([]any); okA {
							parts := make([]string, 0, len(addrs))
							for _, a := range addrs {
								if s, okS := a.(string); okS && strings.TrimSpace(s) != "" {
									parts = append(parts, strings.TrimSpace(s))
								}
							}
							localIPStr = strings.Join(parts, ",")
						} else if s, okS := addrRaw.(string); okS {
							localIPStr = strings.TrimSpace(s)
						}
					}
					if len(reserved) < 3 {
						if resArr, okR := settings["reserved"].([]any); okR && len(resArr) >= 3 {
							reserved = []int{jsonToInt(resArr[0], 0), jsonToInt(resArr[1], 0), jsonToInt(resArr[2], 0)}
						}
					}
					if peers, okP := settings["peers"].([]any); okP && len(peers) > 0 {
						if peer, okPm := peers[0].(map[string]any); okPm && peer != nil {
							if pub == "" {
								pub, _ = peer["publicKey"].(string)
								if pub == "" {
									pub, _ = peer["public_key"].(string)
								}
							}
							if psk == "" {
								psk, _ = peer["preSharedKey"].(string)
								if psk == "" {
									psk, _ = peer["pre_shared_key"].(string)
								}
							}
							if ep == "" {
								ep, _ = peer["endpoint"].(string)
								if ep == "" {
									srv, _ := peer["server"].(string)
									srvPort := jsonToInt(peer["server_port"], 51820)
									if strings.TrimSpace(srv) != "" {
										ep = net.JoinHostPort(strings.TrimSpace(srv), strconv.Itoa(srvPort))
									}
								}
							}
							if len(reserved) < 3 {
								if resArr, okR := peer["reserved"].([]any); okR && len(resArr) >= 3 {
									reserved = []int{jsonToInt(resArr[0], 0), jsonToInt(resArr[1], 0), jsonToInt(resArr[2], 0)}
								}
							}
						}
					}
					if pub == "" {
						pub, _ = settings["peer_public_key"].(string)
					}
					if ep == "" {
						if srv, _ := settings["server"].(string); strings.TrimSpace(srv) != "" {
							srvPort := jsonToInt(settings["server_port"], 51820)
							ep = net.JoinHostPort(strings.TrimSpace(srv), strconv.Itoa(srvPort))
						}
					}
					// Check optional AWG metadata inside settings
					if awgMap, okAwg := settings["amnezia"].(map[string]any); okAwg && awgMap != nil {
						if jc == 0 {
							jc = jsonToInt(awgMap["jc"], 0)
						}
						if jmin == 0 {
							jmin = jsonToInt(awgMap["jmin"], 0)
						}
						if jmax == 0 {
							jmax = jsonToInt(awgMap["jmax"], 0)
						}
						if s1 == 0 {
							s1 = jsonToInt(awgMap["s1"], 0)
						}
						if s2 == 0 {
							s2 = jsonToInt(awgMap["s2"], 0)
						}
						if h1 == "" {
							h1, _ = awgMap["h1"].(string)
						}
						if h2 == "" {
							h2, _ = awgMap["h2"].(string)
						}
						if h3 == "" {
							h3, _ = awgMap["h3"].(string)
						}
						if h4 == "" {
							h4, _ = awgMap["h4"].(string)
						}
					}
					break
				}
			}
		}
	}

	if priv == "" || pub == "" || ep == "" {
		return nil, errors.New("WireGuard/AmneziaWG profile missing secretKey, publicKey, or endpoint")
	}

	privHex, err := decodeWgKeyToHex(priv)
	if err != nil {
		return nil, fmt.Errorf("invalid WireGuard private key: %w", err)
	}
	pubHex, err := decodeWgKeyToHex(pub)
	if err != nil {
		return nil, fmt.Errorf("invalid WireGuard peer public key: %w", err)
	}
	var pskHex string
	if psk != "" {
		if h, pErr := decodeWgKeyToHex(psk); pErr == nil {
			pskHex = h
		}
	}

	localAddrs := make([]netip.Addr, 0, 2)
	for _, rawAddr := range strings.Split(localIPStr, ",") {
		if a, ok := parseCidrAddrOnly(rawAddr); ok {
			localAddrs = append(localAddrs, a)
		}
	}
	if len(localAddrs) == 0 {
		localAddrs = append(localAddrs, netip.MustParseAddr("172.16.0.2"))
	}

	dnsAddrs := make([]netip.Addr, 0, 2)
	for _, rawDns := range strings.Split(dnsStr, ",") {
		if a, ok := parseCidrAddrOnly(rawDns); ok && a.Is4() {
			dnsAddrs = append(dnsAddrs, a)
		}
	}
	if len(dnsAddrs) == 0 {
		dnsAddrs = append(dnsAddrs, netip.MustParseAddr("1.1.1.1"))
	}

	if mtu < 576 || mtu > 1500 {
		mtu = 1280
	}
	if jc < 0 || jc > 32 {
		jc = 4
	}
	if jmin < 0 || jmin > 1280 {
		jmin = 40
	}
	if jmax < jmin || jmax > 1280 {
		if jmin > 0 {
			jmax = jmin + 40
		} else {
			jmax = 70
		}
	}
	if s1 < 0 || s1 > 512 {
		s1 = 0
	}
	if s2 < 0 || s2 > 512 {
		s2 = 0
	}

	var resBytes [3]byte
	if len(reserved) >= 3 {
		resBytes[0] = byte(reserved[0] & 0xff)
		resBytes[1] = byte(reserved[1] & 0xff)
		resBytes[2] = byte(reserved[2] & 0xff)
	}

	rH1 := parseAwgHeaderRange(h1)
	rH2 := parseAwgHeaderRange(h2)
	rH3 := parseAwgHeaderRange(h3)
	rH4 := parseAwgHeaderRange(h4)
	isAmz := strings.EqualFold(prof.Mode, "amneziawg") || strings.EqualFold(prof.Mode, "awg") ||
		jc > 0 || s1 > 0 || s2 > 0 || rH1.set || rH2.set || rH3.set || rH4.set || len(cpsSpecs) > 0

	return &amneziaWgConfig{
		PrivateKey:    privHex,
		PeerPublicKey: pubHex,
		PresharedKey:  pskHex,
		Endpoint:      ep,
		LocalAddrs:    localAddrs,
		DNSAddrs:      dnsAddrs,
		MTU:           mtu,
		Reserved:      resBytes,
		Jc:            jc,
		Jmin:          jmin,
		Jmax:          jmax,
		S1:            s1,
		S2:            s2,
		H1:            rH1,
		H2:            rH2,
		H3:            rH3,
		H4:            rH4,
		CpsSpecs:      cpsSpecs,
		IsAmnezia:     isAmz,
	}, nil
}

// amneziaWgBind wraps wireguard-go conn.Bind with full AmneziaWG junk/padding/header obfuscation
// plus Cloudflare WARP 3-byte reserved client_id support.
type amneziaWgBind struct {
	mu       sync.RWMutex
	inner    conn.Bind
	cfg      *amneziaWgConfig
	cpsSeq   atomic.Uint32
	closed   atomic.Bool
}

func newAmneziaWgBind(cfg *amneziaWgConfig) *amneziaWgBind {
	return &amneziaWgBind{
		inner: conn.NewDefaultBind(),
		cfg:   cfg,
	}
}

func (b *amneziaWgBind) transformSendPacket(pkt []byte) []byte {
	if len(pkt) < 4 || b.cfg == nil {
		return pkt
	}
	msgType := binary.LittleEndian.Uint32(pkt[:4])
	if msgType < 1 || msgType > 4 {
		// Standard WireGuard packet also puts type in pkt[0] with reserved in pkt[1..3]
		if pkt[0] >= 1 && pkt[0] <= 4 {
			msgType = uint32(pkt[0])
		} else {
			return pkt
		}
	}

	padLen := 0
	var newHdr uint32
	hasNewHdr := false
	switch msgType {
	case 1:
		padLen = b.cfg.S1
		if b.cfg.H1.set {
			newHdr = b.cfg.H1.pick()
			hasNewHdr = true
		}
	case 2:
		padLen = b.cfg.S2
		if b.cfg.H2.set {
			newHdr = b.cfg.H2.pick()
			hasNewHdr = true
		}
	case 3:
		if b.cfg.H3.set {
			newHdr = b.cfg.H3.pick()
			hasNewHdr = true
		}
	case 4:
		if b.cfg.H4.set {
			newHdr = b.cfg.H4.pick()
			hasNewHdr = true
		}
	}

	hasReserved := !hasNewHdr && (b.cfg.Reserved[0]|b.cfg.Reserved[1]|b.cfg.Reserved[2]) != 0
	if padLen == 0 && !hasNewHdr && !hasReserved {
		return pkt
	}

	out := make([]byte, padLen+len(pkt))
	if padLen > 0 {
		_, _ = rand.Read(out[:padLen])
	}
	copy(out[padLen:], pkt)
	if hasNewHdr {
		binary.LittleEndian.PutUint32(out[padLen:padLen+4], newHdr)
	} else if hasReserved {
		out[padLen+1] = b.cfg.Reserved[0]
		out[padLen+2] = b.cfg.Reserved[1]
		out[padLen+3] = b.cfg.Reserved[2]
	}
	return out
}

func (b *amneziaWgBind) transformRecvPacket(pkt []byte) ([]byte, bool) {
	if len(pkt) < 4 || b.cfg == nil {
		return pkt, false
	}

	// Check H1 (with optional S1 prefix)
	if b.cfg.H1.set {
		if b.cfg.S1 > 0 && len(pkt) >= b.cfg.S1+4 && b.cfg.H1.matches(binary.LittleEndian.Uint32(pkt[b.cfg.S1:b.cfg.S1+4])) {
			stripped := pkt[b.cfg.S1:]
			binary.LittleEndian.PutUint32(stripped[:4], 1)
			return stripped, true
		}
		if b.cfg.H1.matches(binary.LittleEndian.Uint32(pkt[:4])) {
			binary.LittleEndian.PutUint32(pkt[:4], 1)
			return pkt, true
		}
	} else if b.cfg.S1 > 0 && len(pkt) == 148+b.cfg.S1 && pkt[b.cfg.S1] == 1 {
		stripped := pkt[b.cfg.S1:]
		stripped[1], stripped[2], stripped[3] = 0, 0, 0
		return stripped, true
	}

	// Check H2 (with optional S2 prefix)
	if b.cfg.H2.set {
		if b.cfg.S2 > 0 && len(pkt) >= b.cfg.S2+4 && b.cfg.H2.matches(binary.LittleEndian.Uint32(pkt[b.cfg.S2:b.cfg.S2+4])) {
			stripped := pkt[b.cfg.S2:]
			binary.LittleEndian.PutUint32(stripped[:4], 2)
			return stripped, true
		}
		if b.cfg.H2.matches(binary.LittleEndian.Uint32(pkt[:4])) {
			binary.LittleEndian.PutUint32(pkt[:4], 2)
			return pkt, true
		}
	} else if b.cfg.S2 > 0 && len(pkt) == 92+b.cfg.S2 && pkt[b.cfg.S2] == 2 {
		stripped := pkt[b.cfg.S2:]
		stripped[1], stripped[2], stripped[3] = 0, 0, 0
		return stripped, true
	}

	// Check H3 / H4
	if b.cfg.H3.set && b.cfg.H3.matches(binary.LittleEndian.Uint32(pkt[:4])) {
		binary.LittleEndian.PutUint32(pkt[:4], 3)
		return pkt, true
	}
	if b.cfg.H4.set && b.cfg.H4.matches(binary.LittleEndian.Uint32(pkt[:4])) {
		binary.LittleEndian.PutUint32(pkt[:4], 4)
		return pkt, true
	}

	// Standard WG / WARP reserved-byte clearing
	if pkt[0] >= 1 && pkt[0] <= 4 {
		pkt[1] = 0
		pkt[2] = 0
		pkt[3] = 0
		return pkt, false
	}
	return pkt, false
}

func (b *amneziaWgBind) ensureInnerLocked() conn.Bind {
	if b.inner == nil {
		b.inner = conn.NewDefaultBind()
	}
	return b.inner
}

func (b *amneziaWgBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	inner := b.ensureInnerLocked()
	b.closed.Store(false)
	b.mu.Unlock()
	fns, actualPort, err := inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		origFn := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, rErr := origFn(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] < 4 {
					continue
				}
				decoded, changed := b.transformRecvPacket(packets[j][:sizes[j]])
				if changed && len(decoded) <= len(packets[j]) {
					if &decoded[0] != &packets[j][0] {
						copy(packets[j], decoded)
					}
					sizes[j] = len(decoded)
				}
			}
			return n, rErr
		}
	}
	return wrapped, actualPort, nil
}

func (b *amneziaWgBind) Close() error {
	// wireguard-go calls bind.Close() during IpcSet/BindUpdate and then re-calls
	// ParseEndpoint() and Open() on the same conn.Bind instance. Keep b.inner intact
	// so the bind remains re-openable just like conn.StdNetBind.
	b.closed.Store(true)
	b.mu.RLock()
	inner := b.inner
	b.mu.RUnlock()
	if inner == nil {
		return nil
	}
	return inner.Close()
}

func (b *amneziaWgBind) SetMark(mark uint32) error {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil {
		return nil
	}
	return inner.SetMark(mark)
}

func (b *amneziaWgBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	b.mu.Lock()
	inner := b.ensureInnerLocked()
	b.mu.Unlock()
	return inner.ParseEndpoint(s)
}

func (b *amneziaWgBind) BatchSize() int {
	b.mu.Lock()
	inner := b.ensureInnerLocked()
	b.mu.Unlock()
	return inner.BatchSize()
}

func (b *amneziaWgBind) sendPreHandshakeJunk(inner conn.Bind, ep conn.Endpoint) {
	if b.cfg == nil || inner == nil || ep == nil || b.closed.Load() {
		return
	}
	// 1. Optional AmneziaWG v1.5 CPS signature packets I1..I5
	seq := b.cpsSeq.Add(1)
	for _, spec := range b.cfg.CpsSpecs {
		if pkt := buildAwgCpsPacket(spec, seq); len(pkt) > 0 {
			_ = inner.Send([][]byte{pkt}, ep)
			time.Sleep(500 * time.Microsecond)
		}
	}
	// 2. Junk UDP burst Jc x [Jmin..Jmax]
	jc := b.cfg.Jc
	if jc <= 0 {
		return
	}
	jmin := b.cfg.Jmin
	jmax := b.cfg.Jmax
	if jmin <= 0 {
		jmin = 40
	}
	if jmax < jmin {
		jmax = jmin + 30
	}
	span := jmax - jmin + 1
	for k := 0; k < jc; k++ {
		if b.closed.Load() {
			return
		}
		var rByte [2]byte
		_, _ = rand.Read(rByte[:])
		sz := jmin + (int(binary.LittleEndian.Uint16(rByte[:])) % span)
		if sz < 16 {
			sz = 16
		}
		junk := make([]byte, sz)
		_, _ = rand.Read(junk)
		junk[0] = 0x50 + (junk[0] % 0x2f)
		_ = inner.Send([][]byte{junk}, ep)
		time.Sleep(500 * time.Microsecond)
	}
}

func (b *amneziaWgBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil || ep == nil || len(bufs) == 0 {
		return nil
	}

	isHandshakeInit := false
	outBufs := make([][]byte, len(bufs))
	for i, p := range bufs {
		if len(p) >= 4 && p[0] == 1 {
			isHandshakeInit = true
		}
		outBufs[i] = b.transformSendPacket(p)
	}
	if isHandshakeInit {
		b.sendPreHandshakeJunk(inner, ep)
	}
	return inner.Send(outBufs, ep)
}

type amneziaWireguardSession struct {
	dev       *device.Device
	tnet      *netstack.Net
	bind      *amneziaWgBind
	dnsAddrs  []netip.Addr
	endpoint  string
	isAmnezia bool
	closed    atomic.Bool
}

func (s *amneziaWireguardSession) Close() {
	if s == nil || !s.closed.CompareAndSwap(false, true) {
		return
	}
	if s.dev != nil {
		s.dev.Close()
	}
}

func (s *amneziaWireguardSession) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if s == nil || s.closed.Load() || s.tnet == nil {
		return nil, net.ErrClosed
	}
	return s.tnet.DialContext(ctx, network, addr)
}

func startAmneziaSessionRaw(cfg *amneziaWgConfig) (*amneziaWireguardSession, error) {
	if cfg == nil {
		return nil, errors.New("nil wireguard config")
	}
	resolvedEP := resolveEndpointHostToIPPort(cfg.Endpoint)
	if resolvedEP == "" {
		return nil, errors.New("empty wireguard endpoint")
	}

	tunDev, tnet, err := netstack.CreateNetTUN(cfg.LocalAddrs, cfg.DNSAddrs, cfg.MTU)
	if err != nil {
		return nil, err
	}
	bind := newAmneziaWgBind(cfg)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	var ipcBuilder strings.Builder
	ipcBuilder.WriteString(fmt.Sprintf("private_key=%s\n", cfg.PrivateKey))
	ipcBuilder.WriteString(fmt.Sprintf("public_key=%s\n", cfg.PeerPublicKey))
	if cfg.PresharedKey != "" {
		ipcBuilder.WriteString(fmt.Sprintf("preshared_key=%s\n", cfg.PresharedKey))
	}
	ipcBuilder.WriteString(fmt.Sprintf("endpoint=%s\n", resolvedEP))
	ipcBuilder.WriteString("allowed_ip=0.0.0.0/0\n")
	if err := dev.IpcSet(ipcBuilder.String() + "allowed_ip=::/0\npersistent_keepalive_interval=25\n"); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}

	return &amneziaWireguardSession{
		dev:       dev,
		tnet:      tnet,
		bind:      bind,
		dnsAddrs:  cfg.DNSAddrs,
		endpoint:  resolvedEP,
		isAmnezia: cfg.IsAmnezia,
	}, nil
}

func startAmneziaSessionFromConfig(ctx context.Context, cfg *amneziaWgConfig) (*amneziaWireguardSession, error) {
	sess, err := startAmneziaSessionRaw(cfg)
	if err != nil {
		return nil, err
	}
	if err := verifyAmneziaSessionConnectivity(ctx, sess); err != nil {
		sess.Close()
		return nil, err
	}
	return sess, nil
}

func probeWgTlsTarget(ctx context.Context, sess *amneziaWireguardSession, addrPort, sni string) (int64, error) {
	if sess == nil || sess.tnet == nil {
		return -1, errors.New("nil wireguard session")
	}
	start := time.Now()
	c, err := sess.tnet.DialContext(ctx, "tcp", addrPort)
	if err != nil {
		return -1, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	}
	tConn := tls.Client(c, &tls.Config{
		ServerName: sni,
		RootCAs:    getRamerVerifiedRootCAs(),
		MinVersion: tls.VersionTLS12,
	})
	if hErr := tConn.HandshakeContext(ctx); hErr != nil {
		return -1, hErr
	}
	_ = tConn.Close()
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

func probeWgHttpFallback(ctx context.Context, sess *amneziaWireguardSession) (int64, error) {
	if sess == nil || sess.tnet == nil {
		return -1, errors.New("nil wireguard session")
	}
	start := time.Now()
	c, err := sess.tnet.DialContext(ctx, "tcp", "1.1.1.1:80")
	if err != nil {
		return -1, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	}
	if _, err := io.WriteString(c, "HEAD /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"); err != nil {
		return -1, err
	}
	var hdr [12]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return -1, err
	}
	if !bytes.HasPrefix(hdr[:], []byte("HTTP/")) {
		return -1, errors.New("invalid http response through wireguard")
	}
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

func probeWgUdpDnsFallback(ctx context.Context, sess *amneziaWireguardSession) (int64, error) {
	if sess == nil || sess.tnet == nil {
		return -1, errors.New("nil wireguard session")
	}
	dnsHost := "1.1.1.1"
	if len(sess.dnsAddrs) > 0 && sess.dnsAddrs[0].IsValid() {
		dnsHost = sess.dnsAddrs[0].String()
	}
	query := buildDNSQueryPacket("cloudflare.com", 1)
	start := time.Now()
	c, err := sess.tnet.DialContext(ctx, "udp", net.JoinHostPort(dnsHost, "53"))
	if err != nil {
		return -1, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	}
	if _, err := c.Write(query); err != nil {
		return -1, err
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil || n < 12 {
		if err != nil {
			return -1, err
		}
		return -1, errors.New("short dns reply over wireguard")
	}
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

func probeAmneziaSessionRtt(ctx context.Context, sess *amneziaWireguardSession) (int64, error) {
	if sess == nil || sess.tnet == nil {
		return -1, errors.New("nil wireguard session")
	}
	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type probeRes struct {
		ms  int64
		err error
	}
	ch := make(chan probeRes, 2)
	go func() {
		ms, err := probeWgTlsTarget(raceCtx, sess, "1.1.1.1:443", "cloudflare-dns.com")
		ch <- probeRes{ms: ms, err: err}
	}()
	go func() {
		ms, err := probeWgTlsTarget(raceCtx, sess, "8.8.8.8:443", "dns.google")
		ch <- probeRes{ms: ms, err: err}
	}()

	var firstErr error
	for i := 0; i < 2; i++ {
		select {
		case res := <-ch:
			if res.err == nil && res.ms > 0 {
				raceCancel()
				return res.ms, nil
			}
			if firstErr == nil {
				firstErr = res.err
			}
		case <-ctx.Done():
			firstErr = ctx.Err()
			i = 2
		}
	}

	httpCtx, httpCancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	ms, hErr := probeWgHttpFallback(httpCtx, sess)
	httpCancel()
	if hErr == nil && ms > 0 {
		return ms, nil
	}

	udpCtx, udpCancel := context.WithTimeout(ctx, 2000*time.Millisecond)
	ums, uErr := probeWgUdpDnsFallback(udpCtx, sess)
	udpCancel()
	if uErr == nil && ums > 0 {
		return ums, nil
	}

	if firstErr != nil {
		return -1, firstErr
	}
	if hErr != nil {
		return -1, hErr
	}
	return -1, uErr
}

func verifyAmneziaSessionConnectivity(ctx context.Context, sess *amneziaWireguardSession) error {
	if sess == nil || sess.tnet == nil {
		return errors.New("nil wireguard session")
	}
	if err := probeNetstackTLS(ctx, sess.tnet); err == nil {
		return nil
	}
	_, err := probeAmneziaSessionRtt(ctx, sess)
	return err
}

func (e *Engine) getAmneziaSess() *amneziaWireguardSession {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.awgSess
}

func (e *Engine) connectAmneziaWireguardInternal(deadline time.Time) (*amneziaWireguardSession, error) {
	cfg, err := buildAmneziaConfigFromProfile(e.profile)
	if err != nil {
		return nil, err
	}
	timeout := time.Until(deadline)
	if timeout < 12*time.Second {
		timeout = 18 * time.Second
	}
	ctx, cancel := e.contextWithStopTimeout(timeout)
	defer cancel()
	return startAmneziaSessionFromConfig(ctx, cfg)
}

func (e *Engine) startAmneziaWireguardSession() {
	defer func() { _ = recover() }()
	cfg, err := buildAmneziaConfigFromProfile(e.profile)
	if err != nil {
		e.markFailed("پیکربندی WireGuard/AmneziaWG نامعتبر: "+err.Error(), "خطای پیکربندی WireGuard")
		return
	}

	if cfg.IsAmnezia {
		e.activeTransport.Store(fmt.Sprintf("در حال اتصال AmneziaWG (%s | Jc=%d S1=%d S2=%d)...", cfg.Endpoint, cfg.Jc, cfg.S1, cfg.S2))
	} else {
		e.activeTransport.Store(fmt.Sprintf("در حال اتصال WireGuard (%s)...", cfg.Endpoint))
	}

	timeout := time.Duration(e.timeoutSec) * time.Second
	if timeout < 12*time.Second {
		timeout = 18 * time.Second
	}
	sess, sErr := e.connectAmneziaWireguardInternal(time.Now().Add(timeout))
	if sErr != nil {
		if e.running.Load() && !e.stopping.Load() {
			e.markFailed("خطای اتصال WireGuard/AmneziaWG: "+sErr.Error(), "خطای اتصال WireGuard")
		}
		return
	}

	if !e.running.Load() || e.stopping.Load() {
		sess.Close()
		return
	}

	e.mu.Lock()
	e.awgSess = sess
	e.mu.Unlock()

	e.activeWarpEP.Store(sess.endpoint)
	label := "WireGuard متصل (" + sess.endpoint + ")"
	if cfg.IsAmnezia {
		label = "AmneziaWG متصل (" + sess.endpoint + ")"
	}
	e.markConnected(label, false)
}

func (e *Engine) handleAmneziaWgStream(clientConn net.Conn, targetAddr string) {
	sess := e.getAmneziaSess()
	if sess == nil || sess.closed.Load() {
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	ctx, cancel := e.contextWithStopTimeout(12 * time.Second)
	remote, err := sess.Dial(ctx, "tcp", targetAddr)
	cancel()
	if err != nil {
		replySocks5Outcome(clientConn, 0x04)
		return
	}
	defer remote.Close()
	replySocks5Outcome(clientConn, 0x00)
	if fErr := flushPeekedToRemote(clientConn, remote); fErr != nil {
		return
	}
	e.pipeBidirectional(clientConn, remote)
}

func (e *Engine) handleAmneziaWgUDP(udpConn *net.UDPConn, clientAddr *net.UDPAddr, hdr, payload []byte, host string, port int) {
	sess := e.getAmneziaSess()
	if sess == nil || sess.closed.Load() {
		return
	}
	targetHost := host
	if port == 53 {
		if prefDns, _ := e.preferredCustomDnsIPsForQuery(payload); len(prefDns) > 0 {
			targetHost = prefDns[0]
		} else if len(sess.dnsAddrs) > 0 {
			targetHost = sess.dnsAddrs[0].String()
		}
	}
	ctx, cancel := e.contextWithStopTimeout(5 * time.Second)
	remote, err := sess.Dial(ctx, "udp", net.JoinHostPort(targetHost, strconv.Itoa(port)))
	cancel()
	if err != nil {
		return
	}
	defer remote.Close()
	_ = remote.SetDeadline(time.Now().Add(4 * time.Second))
	if _, wErr := remote.Write(payload); wErr != nil {
		return
	}
	rbuf := make([]byte, 4096)
	rn, rErr := remote.Read(rbuf)
	if rErr != nil || rn <= 0 {
		return
	}
	e.bytesDown.Add(int64(rn))
	out := append(append([]byte(nil), hdr...), rbuf[:rn]...)
	_, _ = udpConn.WriteToUDP(out, clientAddr)
}

func testWireguardDelayJSON(profileJSON string) string {
	type delayResp struct {
		Ok        bool   `json:"ok"`
		DelayMs   int64  `json:"delay_ms"`
		Delay1Ms  int64  `json:"delay1_ms"`
		Delay2Ms  int64  `json:"delay2_ms"`
		JitterMs  int64  `json:"jitter_ms"`
		SpeedKBps int64  `json:"speed_kbps"`
		Stable    bool   `json:"stable"`
		Error     string `json:"error"`
	}
	encodeResp := func(ok bool, ms, d1, d2, jitter, speedKBps int64, stable bool, errStr string) string {
		b, _ := json.Marshal(delayResp{
			Ok:        ok,
			DelayMs:   ms,
			Delay1Ms:  d1,
			Delay2Ms:  d2,
			JitterMs:  jitter,
			SpeedKBps: speedKBps,
			Stable:    stable,
			Error:     errStr,
		})
		return string(b)
	}

	var prof ClientProfile
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return encodeResp(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	var wrapper struct {
		ProbeTimeoutMs int64 `json:"probe_timeout_ms"`
		StabilityCheck bool  `json:"stability_check"`
	}
	_ = json.Unmarshal([]byte(profileJSON), &wrapper)

	cfg, err := buildAmneziaConfigFromProfile(prof)
	if err != nil {
		return encodeResp(false, -1, -1, -1, 0, 0, false, err.Error())
	}

	probeTimeout := resolveProbeTimeoutMs(wrapper.ProbeTimeoutMs)
	if probeTimeout < 4500*time.Millisecond {
		probeTimeout = 4500 * time.Millisecond
	}

	sess, err := startAmneziaSessionRaw(cfg)
	if err != nil {
		return encodeResp(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	defer sess.Close()

	probeOnce := func(timeout time.Duration) (int64, error) {
		pCtx, pCancel := context.WithTimeout(context.Background(), timeout)
		defer pCancel()
		return probeAmneziaSessionRtt(pCtx, sess)
	}

	d1, pErr := probeOnce(probeTimeout)
	if pErr != nil || d1 <= 0 {
		errMsg := "wireguard probe timed out"
		if pErr != nil {
			errMsg = pErr.Error()
		}
		return encodeResp(false, -1, -1, -1, 0, 0, false, errMsg)
	}
	if !wrapper.StabilityCheck {
		return encodeResp(true, d1, d1, d1, 0, 0, true, "")
	}
	d2, p2Err := probeOnce(probeTimeout)
	if p2Err != nil || d2 <= 0 {
		// Second probe failed after initial handshake succeeded: keep first sample or mark unstable
		return encodeResp(true, d1, d1, -1, 0, 0, false, "")
	}
	avg, jitter, stable := evaluateMultiPingStability(d1, d2)
	return encodeResp(true, avg, d1, d2, jitter, 0, stable, "")
}
