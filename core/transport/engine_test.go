package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	xraycore "github.com/xtls/xray-core/core"
)

func TestTransportInitAndLifecycle(t *testing.T) {
	stats := GetStatsJSON()
	if !strings.Contains(stats, `"xray_version"`) {
		t.Fatalf("unexpected GetStatsJSON output: %s", stats)
	}

	priv, pub, err := GenerateX25519KeyPair()
	if err != nil || priv == "" || pub == "" {
		t.Fatalf("GenerateX25519KeyPair failed: %v", err)
	}

	xrayCfg, _ := json.Marshal(map[string]any{
		"inbounds":  []any{map[string]any{"port": 10808, "listen": "127.0.0.1", "protocol": "socks"}},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	})
	payload, _ := json.Marshal(map[string]any{
		"mode":             "xray",
		"xray_config_json": string(xrayCfg),
	})
	delayOut := TestProxyDelayJSON(string(payload))
	var delayParsed map[string]any
	if err := json.Unmarshal([]byte(delayOut), &delayParsed); err != nil {
		t.Fatalf("TestProxyDelayJSON returned invalid json: %s (%v)", delayOut, err)
	}

	autoRegions := resolvePsiphonRegionPasses("auto")
	if len(autoRegions) != 1 || autoRegions[0] != "" {
		t.Fatalf("expected native Auto single concurrent pass [\"\"], got %v", autoRegions)
	}
	lim, init, initCnt := buildPsiphonProtocolPlanWithCdn("auto", "", "")
	if len(lim) != 0 || len(init) < 8 || initCnt < 12 || init[0] != "TLS-OSSH" {
		t.Fatalf("expected unconstrained Auto protocol plan with prioritized initial wave, got lim=%v init=%v cnt=%d", lim, init, initCnt)
	}

	StopTunnel()
}

func TestMciWarpAntiDpiHelpers(t *testing.T) {
	quicPkt := buildMciQuicInitialDecoy(96)
	if len(quicPkt) != 96 || quicPkt[0] != 0xc3 || quicPkt[4] != 0x01 {
		t.Fatalf("unexpected QUIC Initial decoy packet: len=%d head=%x", len(quicPkt), quicPkt[:5])
	}
	quicFull := buildMciQuicInitialDecoy(1200)
	if len(quicFull) != 1200 || quicFull[0] != 0xc3 {
		t.Fatalf("unexpected 1200B QUIC Initial decoy length: %d", len(quicFull))
	}
	quicShort := buildMciQuicShortDecoy(96)
	if len(quicShort) != 96 || (quicShort[0]&0x40) == 0 {
		t.Fatalf("unexpected QUIC short decoy: len=%d head=%x", len(quicShort), quicShort[0])
	}

	stunPkt := buildMciStunDecoy(45)
	if len(stunPkt) != 48 || stunPkt[0] != 0x00 || stunPkt[1] != 0x01 ||
		stunPkt[4] != 0x21 || stunPkt[5] != 0x12 || stunPkt[6] != 0xa4 || stunPkt[7] != 0x42 {
		t.Fatalf("unexpected STUN decoy packet: len=%d head=%x", len(stunPkt), stunPkt[:8])
	}

	dnsPkt := buildMciDnsDecoy()
	if len(dnsPkt) < 32 {
		t.Fatalf("unexpected DNS decoy packet length: %d", len(dnsPkt))
	}

	if !isIranSinkholeIP(net.ParseIP("10.10.34.35")) || !isIranSinkholeIP(net.ParseIP("10.10.34.36")) {
		t.Fatalf("expected 10.10.34.x to be flagged as Iran DPI sinkhole")
	}
	if isIranSinkholeIP(net.ParseIP("1.1.1.1")) || isIranSinkholeIP(net.ParseIP("162.159.192.1")) {
		t.Fatalf("clean Cloudflare IP falsely flagged as sinkhole")
	}

	// Test mciFragmentingConn splits initial TLS ClientHello (0x16 0x03 ...) cleanly
	cli, srv := net.Pipe()
	frag := &mciFragmentingConn{Conn: cli, fragMin: 18, fragMax: 24}
	hello := make([]byte, 75)
	hello[0] = 0x16
	hello[1] = 0x03
	hello[2] = 0x01
	for i := 3; i < len(hello); i++ {
		hello[i] = byte(i)
	}
	var chunkSizes []int
	var received bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 128)
		for received.Len() < len(hello) {
			n, rErr := srv.Read(buf)
			if n > 0 {
				chunkSizes = append(chunkSizes, n)
				received.Write(buf[:n])
			}
			if rErr != nil {
				break
			}
		}
	}()
	if nw, wErr := frag.Write(hello); wErr != nil || nw != len(hello) {
		t.Fatalf("mciFragmentingConn write failed: n=%d err=%v", nw, wErr)
	}
	_ = frag.Close()
	<-readDone
	_ = srv.Close()
	if !bytes.Equal(received.Bytes(), hello) || len(chunkSizes) < 3 {
		t.Fatalf("expected fragmented reassembly across >=3 writes, got chunks=%v len=%d", chunkSizes, received.Len())
	}

	bind := newMciMultiBind([3]byte{1, 2, 3}, false)
	if bind == nil || len(bind.slots) != 1 {
		t.Fatalf("expected 1 stable UDP slot in mciMultiBind, got %v", bind)
	}
	if _, _, err := bind.Open(0); err == nil {
		defer bind.Close()
		if ep, epErr := bind.ParseEndpoint("127.0.0.1:2408"); epErr == nil {
			dataPkt := make([]byte, 64)
			dataPkt[0] = 4
			for i := 0; i < 15; i++ {
				_ = bind.Send([][]byte{dataPkt}, ep)
			}
			if len(bind.slots) != 1 {
				t.Fatalf("expected single UDP socket preserved mid-stream without port hopping")
			}
		}
	}

	if got := normalizeAetherMaskEndpoint("162.159.198.1:443"); got != "162.159.198.1:443" {
		t.Fatalf("MASQUE normalization must keep :443, got %s", got)
	}
	if got := normalizeAetherUdpEndpoint("162.159.198.1:443"); got != "162.159.192.1:2408" {
		t.Fatalf("unexpected normalized UDP endpoint: %s", got)
	}
	if got := normalizeWarpEndpoint("162.159.198.1:443"); got != "162.159.192.1:2408" {
		t.Fatalf("unexpected normalized endpoint: %s", got)
	}

	mimicry := buildAetherNoizeMimicryPackets()
	if len(mimicry) < 5 {
		t.Fatalf("expected >=5 AetherNoize pre-handshake mimicry packets, got %d", len(mimicry))
	}
	quicV2 := buildAetherQuicV2BaitDecoy(1200)
	if len(quicV2) != 1200 || quicV2[1] != 0x6b || quicV2[2] != 0x33 || quicV2[3] != 0x43 || quicV2[4] != 0xcf {
		t.Fatalf("unexpected QUIC v2 version-negotiation bait packet")
	}

	// Test protocol-agnostic non-TLS (OSSH/SSH) initial fragmentation across multiple writes
	nCli, nSrv := net.Pipe()
	nFrag := &mciFragmentingConn{Conn: nCli, fragMin: 7, fragMax: 12, maxFragWrites: 2, fragLimitBytes: 120}
	osshHdr := []byte("SSH-2.0-Psiphon_OSSH_Stealth_Handshake_Payload_For_MCI_DPI_Bypass")
	var nChunks []int
	var nGot bytes.Buffer
	nDone := make(chan struct{})
	go func() {
		defer close(nDone)
		buf := make([]byte, 256)
		for nGot.Len() < len(osshHdr) {
			n, rErr := nSrv.Read(buf)
			if n > 0 {
				nChunks = append(nChunks, n)
				nGot.Write(buf[:n])
			}
			if rErr != nil {
				break
			}
		}
	}()
	if nw, wErr := nFrag.Write(osshHdr); wErr != nil || nw != len(osshHdr) {
		t.Fatalf("non-TLS mciFragmentingConn write failed: n=%d err=%v", nw, wErr)
	}
	_ = nFrag.Close()
	<-nDone
	_ = nSrv.Close()
	if !bytes.Equal(nGot.Bytes(), osshHdr) || len(nChunks) < 4 {
		t.Fatalf("expected non-TLS OSSH payload split into >=4 chunks, got %v len=%d", nChunks, nGot.Len())
	}

	// Test mciDialGuard quarantines recent relay IPs while preserving core Cloudflare probes
	guard := newMciDialGuard()
	guard.recordRecent("203.0.113.55")
	guard.recordRecent("104.16.123.96")
	guard.quarantineRecent(30 * time.Second)
	if !guard.isBad("203.0.113.55") {
		t.Fatalf("expected recent non-probe relay IP to be quarantined")
	}
	if guard.isBad("104.16.123.96") {
		t.Fatalf("expected core Cloudflare speed probe IP to never be quarantined")
	}

	// Test Aether pure swarm leg round-robin & penalty demotion (zero cross-core SOCKS rescue)
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	legA := &mciSwarmLeg{id: "leg-a", kind: "wg", ep: "162.159.192.2:942"}
	legB := &mciSwarmLeg{id: "leg-b", kind: "wg", ep: "188.114.97.3:894"}
	eng.mciLegs = []*mciSwarmLeg{legA, legB}
	legA.penalize(10 * time.Second)
	ordered := eng.getOrderedMciLegs()
	if len(ordered) != 2 || ordered[0].id != "leg-b" {
		t.Fatalf("expected penalized leg-a to be demoted behind healthy leg-b, got %+v", ordered)
	}
	eng.closeAllMciLegs()

	scanRaw := ScanWarpEndpointsJSON("", "")
	var scanParsed map[string]any
	if err := json.Unmarshal([]byte(scanRaw), &scanParsed); err != nil {
		t.Fatalf("ScanWarpEndpointsJSON returned invalid json: %s (%v)", scanRaw, err)
	}
	if okVal, _ := scanParsed["ok"].(bool); okVal {
		t.Fatalf("expected ScanWarpEndpointsJSON with empty key to return ok=false")
	}
}

func TestMciGhostMasqueHelpers(t *testing.T) {
	// 1. QUIC varint round-trip across 1, 2, 4, and 8 byte encodings
	for _, v := range []uint64{0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824} {
		enc := appendMciVarint(nil, v)
		got, n, ok := parseMciVarint(enc)
		if !ok || n != len(enc) || got != v {
			t.Fatalf("varint round-trip failed for %d: got=%d n=%d ok=%v enc=%x", v, got, n, ok, enc)
		}
	}

	// 2. RFC 9484 CONNECT-IP DATAGRAM capsule framing & partial-buffer reassembly
	pkt1 := bytes.Repeat([]byte{0x45, 0x00}, 20)
	pkt2 := bytes.Repeat([]byte{0x60, 0x11}, 24)
	ctrlCap := append(appendMciVarint(nil, 1), appendMciVarint(nil, 2)...)
	ctrlCap = append(ctrlCap, 0xaa, 0xbb)
	stream := append([]byte{}, ctrlCap...)
	stream = append(stream, buildMciDatagramCapsule(pkt1)...)
	stream = append(stream, buildMciDatagramCapsule(pkt2)...)

	if _, _, _, ok, err := parseMciCapsule(ctrlCap[:len(ctrlCap)-1]); err != nil || ok {
		t.Fatalf("expected truncated control capsule to wait for more bytes, ok=%v err=%v", ok, err)
	}
	if _, _, _, ok, err := parseMciCapsule(stream[len(ctrlCap) : len(ctrlCap)+5]); err != nil || ok {
		t.Fatalf("expected truncated datagram capsule to wait for more bytes, ok=%v err=%v", ok, err)
	}

	var decodedDatagrams [][]byte
	rest := stream
	for len(rest) > 0 {
		capType, payload, consumed, ok, err := parseMciCapsule(rest)
		if err != nil || !ok {
			t.Fatalf("parseMciCapsule failed: ok=%v err=%v", ok, err)
		}
		if capType == 0 {
			decodedDatagrams = append(decodedDatagrams, append([]byte(nil), payload...))
		}
		rest = rest[consumed:]
	}
	if len(decodedDatagrams) != 2 || !bytes.Equal(decodedDatagrams[0], pkt1) || !bytes.Equal(decodedDatagrams[1], pkt2) {
		t.Fatalf("decoded MASQUE capsules mismatch: count=%d", len(decodedDatagrams))
	}

	// 3. Ephemeral P-256 client identity & SPKI DER key encoding
	cert, spkiB64, err := generateMciMasqueClientCert()
	if err != nil || len(cert.Certificate) == 0 || spkiB64 == "" {
		t.Fatalf("generateMciMasqueClientCert failed: %v", err)
	}
	spkiBytes, err := base64.StdEncoding.DecodeString(spkiB64)
	if err != nil {
		t.Fatalf("invalid SPKI base64: %v", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(spkiBytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey failed: %v", err)
	}
	ecPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", pubAny)
	}
	ecPriv, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || !ecPub.Equal(&ecPriv.PublicKey) {
		t.Fatalf("MASQUE client private/public key mismatch")
	}

	// 4. Multi-port MASQUE candidate ordering with CluvexStudio/Aether verified gateways
	cands := buildMciMasqueCandidateList("162.159.198.9")
	joined := strings.Join(cands, ",")
	for _, want := range []string{"162.159.198.9:443", "162.159.199.186:443", "162.159.198.183:8443", "162.159.198.206:4443", "162.159.198.2:8095"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected MASQUE candidates to contain %s, got %s", want, joined)
		}
	}

	// 5. Swarm ordering prioritizes healthy MASQUE legs above WG and demotes penalized ones
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	legWg := &mciSwarmLeg{id: "wg1", kind: "wg", ep: "162.159.192.1:2408"}
	legWg2 := &mciSwarmLeg{id: "wg2", kind: "wg", ep: "188.114.97.3:894"}
	legMasque := &mciSwarmLeg{id: "masq1", kind: "masque", ep: "162.159.198.2:443"}
	eng.mciLegs = []*mciSwarmLeg{legWg, legWg2, legMasque}
	ordered := eng.getOrderedMciLegs()
	if len(ordered) != 3 || ordered[0].id != "masq1" {
		t.Fatalf("expected healthy masque leg to be prioritized first, got %+v", ordered)
	}
	legMasque.penalize(10 * time.Second)
	orderedPenalized := eng.getOrderedMciLegs()
	if len(orderedPenalized) != 3 || orderedPenalized[2].id != "masq1" {
		t.Fatalf("expected penalized masque leg to be demoted last, got %+v", orderedPenalized)
	}

	// 6. All 6 Aether protocols x 3 transports resolution + netstackUDPConnBind verification
	pAuto := resolveAetherPlan("auto", "auto", "auto")
	if !pAuto.AllowMasque || !pAuto.AllowWireGuard || !pAuto.PreferMasque || !pAuto.PreferH2 || !pAuto.PreferH3 {
		t.Fatalf("unexpected auto/auto plan: %+v", pAuto)
	}
	pAutoH2 := resolveAetherPlan("auto", "auto", "h2")
	if !pAutoH2.AllowMasque || pAutoH2.AllowWireGuard || !pAutoH2.PreferH2 || pAutoH2.PreferH3 {
		t.Fatalf("expected auto/h2 plan to focus strictly on MASQUE H2, got %+v", pAutoH2)
	}
	pAutoH3 := resolveAetherPlan("auto", "auto", "h3")
	if !pAutoH3.AllowMasque || !pAutoH3.AllowWireGuard || !pAutoH3.SendQuicDecoys || !pAutoH3.PreferH3 || pAutoH3.PreferH2 {
		t.Fatalf("expected auto/h3 plan to enable MASQUE H3 + QUIC-decoy WireGuard, got %+v", pAutoH3)
	}
	pMasque := resolveAetherPlan("auto", "masque", "auto")
	if !pMasque.AllowMasque || pMasque.AllowWireGuard || pMasque.UseGoolWGOverM || pMasque.UseMasqueInM {
		t.Fatalf("unexpected masque plan: %+v", pMasque)
	}
	pWg := resolveAetherPlan("normal", "wireguard", "auto")
	if pWg.AllowMasque || !pWg.AllowWireGuard || pWg.SendQuicDecoys {
		t.Fatalf("unexpected normal wireguard plan: %+v", pWg)
	}
	pWim := resolveAetherPlan("auto", "warp-in-masque", "auto")
	if !pWim.AllowMasque || !pWim.UseGoolWGOverM {
		t.Fatalf("expected warp-in-masque Gool flag, got %+v", pWim)
	}
	pWiw := resolveAetherPlan("auto", "warp-in-warp", "auto")
	if !pWiw.AllowWireGuard || !pWiw.UseGoolWGOverW {
		t.Fatalf("expected warp-in-warp nested WG flag, got %+v", pWiw)
	}
	pMim := resolveAetherPlan("auto", "masque-in-masque", "auto")
	if !pMim.AllowMasque || !pMim.UseMasqueInM {
		t.Fatalf("expected masque-in-masque nested flag, got %+v", pMim)
	}
	nsBind := newNetstackUDPConnBind(nil, [3]byte{1, 2, 3})
	if ep, epErr := nsBind.ParseEndpoint("162.159.192.1:2408"); epErr != nil || ep.DstToString() != "162.159.192.1:2408" {
		t.Fatalf("netstackUDPConnBind ParseEndpoint failed: ep=%v err=%v", ep, epErr)
	}
	if nsBind.BatchSize() != 1 {
		t.Fatalf("expected netstackUDPConnBind BatchSize=1, got %d", nsBind.BatchSize())
	}
	_ = nsBind.Close()

	// 7. Regime classification + Aether mode helpers + MTU parity
	if !isMciWarpRegime("auto") || !isMciWarpRegime("masque") || !isMciWarpRegime("severe") || !isMciWarpRegime("blackout") || !isMciWarpRegime("extreme") || isMciWarpRegime("normal") {
		t.Fatalf("unexpected isMciWarpRegime routing classification")
	}
	if !isAetherMode("aether") || !isAetherMode("warp") || isAetherMode("psiphon") {
		t.Fatalf("unexpected isAetherMode classification")
	}
	engMci := &Engine{profile: ClientProfile{Regime: "masque"}}
	engExt := &Engine{profile: ClientProfile{Regime: "extreme"}}
	if engMci.mciNetMTU() != 1280 || engExt.mciNetMTU() != 1200 {
		t.Fatalf("unexpected mciNetMTU: masque=%d extreme=%d", engMci.mciNetMTU(), engExt.mciNetMTU())
	}
	if !evaluateMciStreamTrickle(16384, 128, 4*time.Second, 0, 0) {
		t.Fatalf("expected TX-without-RX stall to trigger trickle demotion")
	}
	if !evaluateMciStreamTrickle(2048, 8192, time.Second, 8192, 4*time.Second) {
		t.Fatalf("expected active trickle (8KB over 4s) to trigger demotion")
	}
	if evaluateMciStreamTrickle(2048, 65536, time.Second, 65536, 1*time.Second) {
		t.Fatalf("healthy 64 KB/s stream must not be flagged as trickle")
	}
	eng.closeAllMciLegs()
}

func TestPsiphonAntiDpiHelpers(t *testing.T) {
	cycleAuto := buildPsiphonCountryCycle("auto")
	if len(cycleAuto) < 6 || cycleAuto[0] != "" {
		t.Fatalf("expected empty primary entry for auto region, got %v", cycleAuto)
	}
	cycleDe := buildPsiphonCountryCycle("de")
	if cycleDe[0] != "DE" {
		t.Fatalf("expected DE first in country cycle, got %v", cycleDe)
	}
	seen := make(map[string]bool)
	for _, c := range cycleDe {
		if seen[c] {
			t.Fatalf("duplicate country in cycle: %v", cycleDe)
		}
		seen[c] = true
	}

	fMin0, fMax0, w0, _ := sanitizePsiphonFragParams("standard", 0)
	if fMin0 < 10 || fMax0 < fMin0 || w0 < 1 {
		t.Fatalf("unexpected standard initial frag params: %d..%d w=%d", fMin0, fMax0, w0)
	}
	fMin1, fMax1, w1, _ := sanitizePsiphonFragParams("severe", 0)
	if fMin1 != 5 || fMax1 != 11 || w1 != 3 {
		t.Fatalf("unexpected severe stage-1 frag params: %d..%d w=%d", fMin1, fMax1, w1)
	}
	fMin2, fMax2, w2, _ := sanitizePsiphonFragParams("severe", 2)
	if fMin2 != 3 || fMax2 != 7 || w2 != 3 {
		t.Fatalf("unexpected escalated stage-3 frag params: %d..%d w=%d", fMin2, fMax2, w2)
	}

	// Verify startPsiphonSocks5Bridge initializes cleanly, builds CDN targets, and handles stop signal
	stopCh := make(chan struct{})
	bridge, ln, ap, err := startPsiphonSocks5Bridge("severe", newMciDialGuard(), "162.159.198.1:443", stopCh)
	if err != nil || bridge == nil || ln == nil || !ap.IsValid() {
		t.Fatalf("startPsiphonSocks5Bridge failed: %v", err)
	}
	bridge.setOptions("cdn-fronting", "meek", "cloudfront", "d1.cloudfront.net", []string{"13.224.161.90", "13.224.161.90:443", "151.101.1.57:8443"})
	targets := bridge.buildCandidateTargets("d111111abcdef8.cloudfront.net", 443)
	if len(targets) < 3 || targets[0] != "13.224.161.90:443" {
		t.Fatalf("expected user CDN edge prioritized first for CloudFront target, got %v", targets)
	}
	bridge.closeAllConns()
	close(stopCh)
	_ = ln.Close()

	// Verify RFC TLS Record Splitting reconstructs exact original ClientHello handshake payload
	helloPayload := make([]byte, 84)
	helloPayload[0] = 0x01 // ClientHello
	for i := 1; i < len(helloPayload); i++ {
		helloPayload[i] = byte(i * 3)
	}
	origHello := make([]byte, 5+len(helloPayload))
	origHello[0] = 0x16
	origHello[1] = 0x03
	origHello[2] = 0x01
	origHello[3] = byte(len(helloPayload) >> 8)
	origHello[4] = byte(len(helloPayload))
	copy(origHello[5:], helloPayload)

	recs := splitTLSClientHelloToRecords(origHello, 5, 11)
	if len(recs) < 4 {
		t.Fatalf("expected ClientHello split across >=4 TLS records, got %d", len(recs))
	}
	var reassembled []byte
	for idx, rec := range recs {
		if len(rec) < 6 || rec[0] != 0x16 || rec[1] != 0x03 || rec[2] != 0x01 {
			t.Fatalf("invalid TLS record header #%d: %x", idx, rec)
		}
		rLen := int(rec[3])<<8 | int(rec[4])
		if 5+rLen != len(rec) {
			t.Fatalf("mismatched TLS record length #%d: want %d got %d", idx, rLen, len(rec)-5)
		}
		reassembled = append(reassembled, rec[5:]...)
	}
	if !bytes.Equal(reassembled, helloPayload) {
		t.Fatalf("reassembled ClientHello handshake bytes mismatch")
	}

	// Verify sinkhole filter and CDN provider classifier + edge IP parser
	for _, bad := range []string{"10.10.34.35", "127.0.0.1", "100.64.1.1", "192.168.1.1"} {
		if !isPsiphonSinkholeIP(net.ParseIP(bad)) {
			t.Fatalf("expected %s to be blocked as sinkhole/private IP", bad)
		}
	}
	for _, clean := range []string{"13.224.161.90", "151.101.1.57", "104.16.123.96"} {
		if isPsiphonSinkholeIP(net.ParseIP(clean)) {
			t.Fatalf("clean CDN IP %s falsely flagged as sinkhole", clean)
		}
	}
	if classifyPsiphonCdnProvider("d2abc.cloudfront.net", "auto") != "cloudfront" ||
		classifyPsiphonCdnProvider("cdn.fastly.net", "auto") != "fastly" ||
		classifyPsiphonCdnProvider("a248.e.akamai.net", "auto") != "akamai" ||
		classifyPsiphonCdnProvider("s3.amazonaws.com", "auto") != "direct" ||
		classifyPsiphonCdnProvider("ajax.aspnetcdn.com", "auto") != "azure" ||
		classifyPsiphonCdnProvider("fonts.googleapis.com", "auto") != "google" ||
		classifyPsiphonCdnProvider("cloudflare-dns.com", "auto") != "cloudflare" ||
		classifyPsiphonCdnProvider("custom.example.com", "fastly") != "fastly" {
		t.Fatalf("classifyPsiphonCdnProvider returned unexpected classification")
	}

	// Verify Shir-o-Khorshid CDN Fronting strategy upgrades :80 FRONTED-MEEK-HTTP to pypi.org TLS (:443) or HTTP No-SNI (:80)
	okFastlyTls, provF, upgF, portF, sniF, _ := resolveFrontingDialStrategy("prod.global.ssl.fastly.net", 80, "cdn-fronting", "fastly-pypi", "pypi.org", 0)
	if !okFastlyTls || provF != "fastly" || !upgF || portF != 443 || sniF != "pypi.org" {
		t.Fatalf("unexpected fastly-pypi strategy: ok=%v prov=%s upg=%v port=%d sni=%s", okFastlyTls, provF, upgF, portF, sniF)
	}
	okFastlyHttp, provFH, upgFH, portFH, _, _ := resolveFrontingDialStrategy("prod.global.ssl.fastly.net", 80, "cdn-fronting", "fastly-http", "pypi.org", 0)
	if !okFastlyHttp || provFH != "fastly" || upgFH || portFH != 80 {
		t.Fatalf("unexpected fastly-http strategy: ok=%v prov=%s upg=%v port=%d", okFastlyHttp, provFH, upgFH, portFH)
	}
	okAkamai, provAk, upgAk, portAk, sniAk, _ := resolveFrontingDialStrategy("a248.e.akamai.net", 80, "cdn-fronting", "akamai", "", 0)
	if !okAkamai || provAk != "akamai" || !upgAk || portAk != 443 || sniAk != "digikala.com" {
		t.Fatalf("unexpected akamai strategy: ok=%v prov=%s upg=%v port=%d sni=%s", okAkamai, provAk, upgAk, portAk, sniAk)
	}

	// Verify CDN fronting & native unconstrained Auto protocol plans + embedded server list decode
	limCdn, _, _ := buildPsiphonProtocolPlan("cdn-fronting", "auto")
	if len(limCdn) == 0 || limCdn[0] != "FRONTED-MEEK-HTTP-OSSH" {
		t.Fatalf("expected FRONTED-MEEK-HTTP-OSSH prioritized in cdn-fronting plan, got %v", limCdn)
	}
	limBeast, initBeast, initCnt := buildPsiphonProtocolPlan("auto", "auto")
	if len(limBeast) != 0 || len(initBeast) < 8 || initCnt < 12 || initBeast[0] != "TLS-OSSH" {
		t.Fatalf("expected unconstrained Auto protocol plan with prioritized initial wave, got lim=%v init=%v cnt=%d", limBeast, initBeast, initCnt)
	}
	if emb := getEmbeddedPsiphonServerList(); len(emb) < 50000 {
		t.Fatalf("expected embedded Psiphon server list to decode cleanly, got len=%d", len(emb))
	}

	parsedEdges := parsePsiphonEdgeIPs("13.224.161.90, 13.224.161.90:443\n151.101.1.57:8443 invalid_host")
	if len(parsedEdges) != 2 || parsedEdges[0] != "13.224.161.90:443" || parsedEdges[1] != "151.101.1.57:8443" {
		t.Fatalf("unexpected parsePsiphonEdgeIPs result: %v", parsedEdges)
	}

	// Verify ScanPsiphonCdnJSON returns valid structured JSON
	cdnScanRaw := ScanPsiphonCdnJSON("auto", "pypi.org")
	var cdnScanObj map[string]any
	if uErr := json.Unmarshal([]byte(cdnScanRaw), &cdnScanObj); uErr != nil {
		t.Fatalf("ScanPsiphonCdnJSON returned invalid JSON: %s (%v)", cdnScanRaw, uErr)
	}
	if _, hasOk := cdnScanObj["ok"]; !hasOk {
		t.Fatalf("expected 'ok' key in ScanPsiphonCdnJSON output: %s", cdnScanRaw)
	}
	if _, hasEps := cdnScanObj["endpoints"]; !hasEps {
		t.Fatalf("expected 'endpoints' key in ScanPsiphonCdnJSON output: %s", cdnScanRaw)
	}

	// Verify skipDNSName + extractAllARecords handle compressed DNS answers and filter Iran ISP sinkholes
	dnsResp := []byte{
		0x42, 0x19, 0x81, 0x80, // Header
		0x00, 0x01, 0x00, 0x02, // QD=1, AN=2
		0x00, 0x00, 0x00, 0x00, // NS=0, AR=0
		// Question: d1.cloudfront.net (offset 12)
		0x02, 'd', '1', 0x0a, 'c', 'l', 'o', 'u', 'd', 'f', 'r', 'o', 'n', 't', 0x03, 'n', 'e', 't', 0x00,
		0x00, 0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN
		// Answer 1: compressed ptr 0xC00C, A=10.10.34.35 (sinkhole -> must be filtered out)
		0xc0, 0x0c,
		0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
		10, 10, 34, 35,
		// Answer 2: compressed ptr 0xC00C, A=13.224.161.90 (clean CloudFront IP)
		0xc0, 0x0c,
		0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
		13, 224, 161, 90,
	}
	if nextOff, ok := skipDNSName(dnsResp, 12); !ok || nextOff != 31 {
		t.Fatalf("skipDNSName expected nextOff=31 ok=true, got nextOff=%d ok=%v", nextOff, ok)
	}
	if nextPtr, ok := skipDNSName(dnsResp, 35); !ok || nextPtr != 37 {
		t.Fatalf("skipDNSName compressed ptr expected nextPtr=37 ok=true, got nextPtr=%d ok=%v", nextPtr, ok)
	}
	if _, ok := skipDNSName([]byte{0xc0}, 0); ok {
		t.Fatalf("skipDNSName should reject truncated compression pointer")
	}
	gotARecords := extractAllARecords(dnsResp)
	if len(gotARecords) != 1 || gotARecords[0] != "13.224.161.90" {
		t.Fatalf("extractAllARecords expected [13.224.161.90], got %v", gotARecords)
	}

	// Verify Engine.Stop completes rapidly without hanging
	stopEng := &Engine{stopCh: make(chan struct{}), clientConns: make(map[net.Conn]struct{})}
	stopEng.running.Store(true)
	t0 := time.Now()
	stopEng.Stop()
	if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
		t.Fatalf("Engine.Stop took too long (%v); risk of UI disconnect freeze", elapsed)
	}
}

func TestWarpProactiveRoamingAndSwarmDiversity(t *testing.T) {
	// 1. Verify single-socket mciMultiBind preserves its slot across TX packets and stamps WG reserved client_id bytes
	bind := newMciMultiBind([3]byte{0x11, 0x22, 0x33}, false)
	if _, _, err := bind.Open(0); err == nil {
		defer bind.Close()
		if ep, epErr := bind.ParseEndpoint("127.0.0.1:2408"); epErr == nil {
			pkt := make([]byte, 64)
			pkt[0] = 4
			for i := 0; i < 10; i++ {
				_ = bind.Send([][]byte{pkt}, ep)
			}
			if len(bind.slots) != 1 {
				t.Fatalf("expected single stable UDP slot in mciMultiBind, got %d", len(bind.slots))
			}
			if pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
				t.Fatalf("expected caller slice reserved bytes untouched when cloning TX packet, got %x", pkt[:4])
			}
		}
	}

	// 2. Verify shouldSkipActiveProbe skips competing active probes when real streams are healthy,
	//    but still probes on stall wakeups or idle/penalized legs.
	nowNano := time.Now().UnixNano()
	activeLeg := &mciSwarmLeg{id: "m1", kind: "masque"}
	activeLeg.activeConns.Store(2)
	activeLeg.lastHealthyNano.Store(nowNano - int64(3*time.Second))
	if !shouldSkipActiveProbe(activeLeg, false, nowNano) {
		t.Fatalf("expected healthy active leg to skip competing speed probe")
	}
	if shouldSkipActiveProbe(activeLeg, true, nowNano) {
		t.Fatalf("stall wakeup must force probe even on active leg")
	}
	activeLeg.penalize(15 * time.Second)
	if shouldSkipActiveProbe(activeLeg, false, nowNano) {
		t.Fatalf("penalized leg must not skip probe")
	}

	// 3. Verify selectDistinctMciMasqueCandidates prefers distinct unused edge IPs before reusing IPs on alt ports
	cands := []string{
		"162.159.198.2:443",
		"162.159.198.2:8443",
		"162.159.198.3:8443",
		"162.159.198.4:4443",
	}
	used := []*mciSwarmLeg{
		{id: "m0", kind: "masque", ep: "162.159.198.2:443"},
	}
	picks := selectDistinctMciMasqueCandidates(cands, used, 2)
	if len(picks) != 2 || picks[0] != "162.159.198.3:8443" || picks[1] != "162.159.198.4:4443" {
		t.Fatalf("expected distinct-IP MASQUE picks [.3:8443, .4:4443], got %v", picks)
	}

	// 4. Verify getOrderedMciLegs balances parallel connections across multi-channel MASQUE legs by active load then speed
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	mBusy := &mciSwarmLeg{id: "masq-busy", kind: "masque", ep: "162.159.198.2:443"}
	mBusy.activeConns.Store(4)
	mBusy.lastSpeedBps.Store(500 * 1024)
	mFastIdle := &mciSwarmLeg{id: "masq-fast", kind: "masque", ep: "162.159.198.3:8443"}
	mFastIdle.activeConns.Store(0)
	mFastIdle.lastSpeedBps.Store(900 * 1024)
	mSlowIdle := &mciSwarmLeg{id: "masq-slow", kind: "masque", ep: "162.159.198.4:4443"}
	mSlowIdle.activeConns.Store(0)
	mSlowIdle.lastSpeedBps.Store(120 * 1024)
	eng.mciLegs = []*mciSwarmLeg{mBusy, mSlowIdle, mFastIdle}
	ordered := eng.getOrderedMciLegs()
	if len(ordered) != 3 || ordered[0].id != "masq-fast" || ordered[2].id != "masq-busy" {
		t.Fatalf("expected least-loaded fastest masque channel first and busy last, got %+v", ordered)
	}
	eng.closeAllMciLegs()
}

func TestPsiphonSelectionStrictness(t *testing.T) {
	// 1. Explicit countries (including newly expanded list) MUST NOT silently fall back to Auto ("")
	for _, cc := range []string{"de", "fr", "ca", "ch", "se", "au", "rs", "lt"} {
		got := resolvePsiphonRegionPasses(cc)
		want := strings.ToUpper(cc)
		if len(got) != 1 || got[0] != want {
			t.Fatalf("expected strict [%s] passes with no auto fallback, got %v", want, got)
		}
	}
	// 1b. Auto region uses a single unconstrained concurrent pass [""] so Psiphon picks fastest country automatically (no sequential slow loops)
	autoPasses := resolvePsiphonRegionPasses("auto")
	if len(autoPasses) != 1 || autoPasses[0] != "" {
		t.Fatalf("expected Auto region passes to be single unconstrained [\"\"], got %v", autoPasses)
	}
	cycle := buildPsiphonCountryCycle("auto")
	if len(cycle) < 4 || cycle[0] != "" || cycle[1] != "DE" || cycle[2] != "NL" {
		t.Fatalf("expected country cycle [\"\" DE NL ...], got %v", cycle)
	}
	usIdx, deIdx := -1, -1
	for i, c := range cycle {
		if c == "US" {
			usIdx = i
		}
		if c == "DE" {
			deIdx = i
		}
	}
	if deIdx < 0 || usIdx < 0 || deIdx >= usIdx {
		t.Fatalf("expected DE ahead of US in Psiphon country cycle, got %v", cycle)
	}

	// 1c. Standalone Auto protocol plan is unconstrained (nil limit) with a smart initial wave + explicit CDN fronting protocol options work cleanly
	limAuto, initAuto, cntAuto := buildPsiphonProtocolPlan("auto", "")
	if len(limAuto) != 0 || len(initAuto) < 8 || cntAuto < 12 || initAuto[0] != "TLS-OSSH" {
		t.Fatalf("expected unconstrained Auto protocol plan with prioritized initial wave, got lim=%v init=%v cnt=%d", limAuto, initAuto, cntAuto)
	}
	if gotOssh, _, _ := buildPsiphonProtocolPlanWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-OSSH"); len(gotOssh) != 1 || gotOssh[0] != "FRONTED-MEEK-OSSH" {
		t.Fatalf("expected [FRONTED-MEEK-OSSH], got %v", gotOssh)
	}
	if gotHttp, _, _ := buildPsiphonProtocolPlanWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-HTTP-OSSH"); len(gotHttp) != 1 || gotHttp[0] != "FRONTED-MEEK-HTTP-OSSH" {
		t.Fatalf("expected [FRONTED-MEEK-HTTP-OSSH], got %v", gotHttp)
	}
	if gotQuic, _, _ := buildPsiphonProtocolPlanWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-QUIC-OSSH"); len(gotQuic) != 1 || gotQuic[0] != "FRONTED-MEEK-QUIC-OSSH" {
		t.Fatalf("expected [FRONTED-MEEK-QUIC-OSSH], got %v", gotQuic)
	}
	if gotCdnAlias, _, _ := buildPsiphonProtocolPlanWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-CDN-OSSH"); len(gotCdnAlias) != 2 || gotCdnAlias[0] != "FRONTED-MEEK-OSSH" || gotCdnAlias[1] != "FRONTED-MEEK-HTTP-OSSH" {
		t.Fatalf("expected FRONTED-MEEK-CDN-OSSH mapped safely to TLS+HTTP fronted meek, got %v", gotCdnAlias)
	}

	// 2. Auto uses 2 clean direct tunnels to avoid cellular congestion; Turbo-Steady activates 5 parallel tunnels
	if got := psiphonTunnelPoolSize("turbo-steady"); got != 5 {
		t.Fatalf("expected TunnelPoolSize=5 for turbo-steady, got %d", got)
	}
	if got := psiphonTunnelPoolSize("auto"); got != 2 {
		t.Fatalf("expected TunnelPoolSize=2 for auto, got %d", got)
	}
	limTurboAuto, initTurboAuto, cntTurboAuto := buildPsiphonProtocolPlan("turbo-steady", "auto")
	if len(limTurboAuto) != 0 || cntTurboAuto < 12 || len(initTurboAuto) < 4 {
		t.Fatalf("unexpected turbo-steady auto plan: lim=%v init=%v cnt=%d", limTurboAuto, initTurboAuto, cntTurboAuto)
	}
	if initTurboAuto[0] != "TLS-OSSH" || initTurboAuto[1] != "OSSH" {
		t.Fatalf("expected fast direct TLS-OSSH & OSSH ahead of CDN fronting in turbo-steady auto, got %v", initTurboAuto)
	}
	limMultiCdn, _, _ := buildPsiphonProtocolPlan("turbo-steady", "multi-cdn")
	if len(limMultiCdn) < 3 || limMultiCdn[0] != "FRONTED-MEEK-HTTP-OSSH" {
		t.Fatalf("unexpected turbo-steady multi-cdn plan: %v", limMultiCdn)
	}
	limQuicTls, _, _ := buildPsiphonProtocolPlan("turbo-steady", "quic-tls")
	if len(limQuicTls) < 3 || limQuicTls[0] != "TLS-OSSH" {
		t.Fatalf("unexpected turbo-steady quic-tls plan: %v", limQuicTls)
	}

	// 3. UpstreamProxyURL routes TCP through SOCKS5 bridge, while leaving UDP protocols (QUIC-OSSH & FRONTED-MEEK-QUIC-OSSH) proxy-free
	ap := netip.MustParseAddrPort("127.0.0.1:10855")
	if got := psiphonUpstreamProxyURL("turbo-steady", "auto", ap); got != "socks5://127.0.0.1:10855" {
		t.Fatalf("expected bridge socks5 URL for turbo-steady auto, got %q", got)
	}
	if got := psiphonUpstreamProxyURL("turbo-steady", "quic-tls", ap); got != "socks5://127.0.0.1:10855" {
		t.Fatalf("expected bridge socks5 URL for turbo-steady quic-tls, got %q", got)
	}
	if got := psiphonUpstreamProxyURL("auto", "quic-obfs", ap); got != "" {
		t.Fatalf("expected empty upstream proxy URL whenever directProto is quic-obfs, got %q", got)
	}
	if got := psiphonUpstreamProxyURLWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-QUIC-OSSH", ap); got != "" {
		t.Fatalf("expected empty upstream proxy URL whenever cdnProto is FRONTED-MEEK-QUIC-OSSH, got %q", got)
	}

	// 4. Turbo-Steady rotates CDN edge IPs across parallel tunnel connections (seq=0 vs seq=1)
	stopCh := make(chan struct{})
	defer close(stopCh)
	bridge, ln, _, err := startPsiphonSocks5Bridge("severe", nil, "", stopCh)
	if err != nil {
		t.Fatalf("startPsiphonSocks5Bridge failed: %v", err)
	}
	defer ln.Close()
	defer bridge.closeAllConns()
	bridge.setOptions("turbo-steady", "auto", "auto", "pypi.org", []string{"151.101.2.132:443", "151.101.66.132:443", "151.101.130.132:443"})
	tSeq0 := bridge.buildCandidateTargetsWithSeq("prod.global.ssl.fastly.net", 443, 0)
	tSeq1 := bridge.buildCandidateTargetsWithSeq("prod.global.ssl.fastly.net", 443, 1)
	if len(tSeq0) < 3 || len(tSeq1) < 3 || tSeq0[0] == tSeq1[0] {
		t.Fatalf("expected distinct leading edge IPs across turbo-steady seq rotation, seq0=%v seq1=%v", tSeq0, tSeq1)
	}

	// 4b. Concurrent bridge.setOptions & buildCandidateTargetsWithSeq must remain race-free
	var bridgeWg sync.WaitGroup
	for g := 0; g < 4; g++ {
		bridgeWg.Add(1)
		go func(id int) {
			defer bridgeWg.Done()
			for step := 0; step < 30; step++ {
				bridge.setOptions("auto", "auto", "fastly-pypi", "pypi.org", []string{"151.101.2.132:443", "151.101.66.132:443"})
				_ = bridge.buildCandidateTargetsWithSeq("prod.global.ssl.fastly.net", 443, uint64(id+step))
			}
		}(g)
	}
	bridgeWg.Wait()

	// 5. Post-connect DPI blackhole detector catches complete zero-RX dead sockets without dropping valid slow traffic
	if !evaluatePsiphonCarrierThrottle(64*1024, 12*time.Second, 500*time.Millisecond, 12*time.Second, 64*1024, 0) {
		t.Fatalf("expected active-TX zero-RX blackhole to trigger carrier failover")
	}
	if evaluatePsiphonCarrierThrottle(2*1024, 3500*time.Millisecond, 1*time.Second, 8*time.Second, 40*1024, 4*1024) {
		t.Fatalf("legitimate slow/interactive traffic must NOT be severed by carrier throttle watchdog")
	}
	if evaluatePsiphonCarrierThrottle(0, 30*time.Second, 30*time.Second, 10*time.Second, 0, 0) {
		t.Fatalf("idle tunnel must NEVER be dropped by carrier throttle watchdog")
	}
	if evaluatePsiphonCarrierThrottle(1024, 200*time.Millisecond, 200*time.Millisecond, 8*time.Second, 64*1024, 256*1024) {
		t.Fatalf("healthy high-throughput stream must NEVER be dropped by carrier throttle watchdog")
	}

	// 6. Disconnect-only health evaluator (never kills stable live tunnels on transient low throughput)
	if bad, why := evaluatePsiphonEarlyHealth(4*time.Second, true, 0, 0, 0, 0, 0); !bad || why != "disconnect" {
		t.Fatalf("expected early disconnect detection, got bad=%v why=%q", bad, why)
	}
	if bad, _ := evaluatePsiphonEarlyHealth(9*time.Second, false, 20*1024, 0, 4*time.Second, 180*1024, 30*1024); bad {
		t.Fatalf("transient speed fluctuations must NOT kill connected Psiphon tunnel")
	}
	if bad, _ := evaluatePsiphonEarlyHealth(45*time.Second, false, 16*1024, 25*1024, 3500*time.Millisecond, 120*1024, 35*1024); bad {
		t.Fatalf("live tunnel below 50 KB/s must stay connected without speed_drop churn")
	}
	if bad, _ := evaluatePsiphonEarlyHealth(45*time.Second, false, 0, 0, 20*time.Second, 0, 0); bad {
		t.Fatalf("idle tunnel after 15s must NOT trigger false switch")
	}

	// 7. Concurrent StopTunnel / GetStatsJSON & mciMultiBind Close must never panic
	mb := newMciMultiBind([3]byte{}, false)
	_ = mb.Close()
	if _, _, pErr := mb.Open(0); pErr == nil {
		t.Fatalf("expected error opening closed mciMultiBind")
	}
	StopTunnel()
	if stats := GetStatsJSON(); !strings.Contains(stats, `"connect_state":"idle"`) {
		t.Fatalf("expected idle stats JSON after StopTunnel, got %s", stats)
	}
}

func containsStringFold(items []string, needle string) bool {
	for _, it := range items {
		if strings.EqualFold(it, needle) {
			return true
		}
	}
	return false
}

func TestAutoRegimesAndDirectMode(t *testing.T) {
	// 1. Direct tunnel mode is distinct from turbo-steady and maps each sub-protocol strictly
	if got := psiphonTunnelPoolSize("direct"); got != 2 {
		t.Fatalf("expected TunnelPoolSize=2 for direct, got %d", got)
	}
	limTls, _, _ := buildPsiphonProtocolPlan("direct", "tls-ossh")
	if len(limTls) != 1 || limTls[0] != "TLS-OSSH" {
		t.Fatalf("expected direct tls-ossh plan [TLS-OSSH], got %v", limTls)
	}
	limOssh, _, _ := buildPsiphonProtocolPlan("direct", "ossh")
	if len(limOssh) != 1 || limOssh[0] != "OSSH" {
		t.Fatalf("expected direct ossh plan [OSSH], got %v", limOssh)
	}
	limQuic, _, _ := buildPsiphonProtocolPlan("direct", "quic-obfs")
	if len(limQuic) != 1 || limQuic[0] != "QUIC-OSSH" {
		t.Fatalf("expected direct quic-obfs plan [QUIC-OSSH], got %v", limQuic)
	}
	limMeek, _, _ := buildPsiphonProtocolPlan("direct", "meek")
	if len(limMeek) < 2 || limMeek[0] != "UNFRONTED-MEEK-HTTPS-OSSH" {
		t.Fatalf("expected direct meek plan starting with UNFRONTED-MEEK-HTTPS-OSSH, got %v", limMeek)
	}

	ap := netip.MustParseAddrPort("127.0.0.1:10855")
	if got := psiphonUpstreamProxyURL("direct", "quic-obfs", ap); got != "" {
		t.Fatalf("expected empty upstream proxy URL for direct quic-obfs (UDP), got %q", got)
	}
	if got := psiphonUpstreamProxyURL("direct", "tls-ossh", ap); got != "socks5://127.0.0.1:10855" {
		t.Fatalf("expected bridge socks5 URL for direct tls-ossh, got %q", got)
	}

	// 2. Direct mode must NOT rewrite non-CDN domains with user CDN edges
	stopCh := make(chan struct{})
	defer close(stopCh)
	bridge, ln, _, err := startPsiphonSocks5Bridge("hyper", nil, "", stopCh)
	if err != nil {
		t.Fatalf("startPsiphonSocks5Bridge failed: %v", err)
	}
	defer ln.Close()
	defer bridge.closeAllConns()
	bridge.setOptions("direct", "tls-ossh", "auto", "pypi.org", []string{"151.101.2.132:443"})
	directTargets := bridge.buildCandidateTargetsWithSeq("198.51.100.42", 443, 0)
	if len(directTargets) != 1 || directTargets[0] != "198.51.100.42:443" {
		t.Fatalf("direct tls-ossh must bypass CDN edge injection, got %v", directTargets)
	}

	// 3. Psiphon Hyper-Flow frag params balance anti-throttle split with low latency
	hMin, hMax, hWrites, hLim := sanitizePsiphonFragParams("hyper", 0)
	if hMin < 10 || hMax < hMin || hWrites != 1 || hLim < 160 {
		t.Fatalf("unexpected hyper frag params: (%d,%d,%d,%d)", hMin, hMax, hWrites, hLim)
	}

	// 4. Auto network regime selectors pick optimal WARP & Psiphon strategies
	if got := selectOptimalWarpRegime(true, 110, true, 90); got != "normal" {
		t.Fatalf("expected normal when clean low-latency UDP works, got %q", got)
	}
	if got := selectOptimalWarpRegime(true, 140, false, 0); got != "masque" {
		t.Fatalf("expected masque when UDP blocked & MASQUE fast, got %q", got)
	}
	if got := selectOptimalWarpRegime(false, 0, false, 0); got != "extreme" {
		t.Fatalf("expected extreme when both probes blocked, got %q", got)
	}
	if got := selectOptimalPsiphonRegime(true, 140, true, 160, true); got != "hyper" {
		t.Fatalf("expected hyper when both Fastly and Akamai fast, got %q", got)
	}
	if got := selectOptimalPsiphonRegime(false, 0, false, 0, true); got != "severe" {
		t.Fatalf("expected severe fallback when TLS probes fail but DoH open, got %q", got)
	}
	if got := selectOptimalPsiphonRegime(false, 0, false, 0, false); got != "blackout" {
		t.Fatalf("expected blackout when everything blocked, got %q", got)
	}
}

func TestPsiphonLastGoodPersistenceAndPriority(t *testing.T) {
	tmpDir := t.TempDir()
	saved := psiphonLastGoodConfig{
		Mode:           "cdn-fronting",
		DirectProto:    "auto",
		CdnProto:       "FRONTED-MEEK-OSSH",
		TunnelProtocol: "FRONTED-MEEK-OSSH",
		CdnProvider:    "fastly",
		CdnHost:        "pypi.org",
		EdgeEndpoint:   "151.101.66.132:443",
		ServerRegion:   "NL",
		RouteLabel:     "Fastly + pypi.org (TLS)",
	}
	if err := savePsiphonLastGood(tmpDir, saved); err != nil {
		t.Fatalf("savePsiphonLastGood failed: %v", err)
	}

	loaded, ok := loadPsiphonLastGood(tmpDir)
	if !ok {
		t.Fatalf("expected loadPsiphonLastGood to find saved config")
	}
	if loaded.EdgeEndpoint != saved.EdgeEndpoint || loaded.TunnelProtocol != saved.TunnelProtocol || loaded.ServerRegion != "NL" || loaded.CdnProto != "FRONTED-MEEK-OSSH" {
		t.Fatalf("loaded last-good mismatch: %+v", loaded)
	}

	// Verify newer successful config cleanly overwrites previous last-good
	newer := psiphonLastGoodConfig{
		Mode:           "auto",
		DirectProto:    "auto",
		TunnelProtocol: "TLS-OSSH",
		ServerRegion:   "DE",
		RouteLabel:     "Auto TLS-OSSH",
		SavedAtUnix:    time.Now().Unix() + 5,
	}
	if err := savePsiphonLastGood(tmpDir, newer); err != nil {
		t.Fatalf("savePsiphonLastGood overwrite failed: %v", err)
	}
	loadedNew, ok := loadPsiphonLastGood(tmpDir)
	if !ok || loadedNew.TunnelProtocol != "TLS-OSSH" || loadedNew.ServerRegion != "DE" {
		t.Fatalf("expected newest saved config TLS-OSSH/DE, got %+v", loadedNew)
	}

	// Verify async region refinement updates ServerRegion cleanly
	updatePsiphonLastGoodRegion(tmpDir, "NL")
	updated, ok := loadPsiphonLastGood(tmpDir)
	if !ok || updated.ServerRegion != "NL" || updated.TunnelProtocol != "TLS-OSSH" {
		t.Fatalf("expected updated ServerRegion=NL with preserved TunnelProtocol, got %+v", updated)
	}

	// Verify compatibility rules across Auto, matching CDN provider/proto/host, and strict region
	if !isPsiphonLastGoodCompatible("auto", "auto", "auto", "auto", "", "auto", updated) {
		t.Fatalf("auto mode must accept saved auto last-good config")
	}
	if isPsiphonLastGoodCompatible("auto", "auto", "auto", "auto", "", "auto", saved) {
		t.Fatalf("auto mode must NOT lock Phase 0 into slow cdn-fronting last-good config")
	}
	if isPsiphonLastGoodCompatible("direct", "tls-ossh", "auto", "auto", "", "auto", saved) {
		t.Fatalf("strict direct mode must reject saved cdn-fronting last-good config")
	}
	if !isPsiphonLastGoodCompatible("cdn-fronting", "auto", "fastly", "FRONTED-MEEK-OSSH", "pypi.org", "NL", saved) {
		t.Fatalf("matching cdn-fronting provider/proto/host/region must match saved config")
	}
	if isPsiphonLastGoodCompatible("cdn-fronting", "auto", "fastly", "FRONTED-MEEK-QUIC-OSSH", "pypi.org", "NL", saved) {
		t.Fatalf("mismatched cdnProto must reject incompatible saved cdn-fronting config")
	}

	// Verify strictHint locks Phase 0 to exact last-working protocol without overriding strict boundaries
	strictAutoLim, strictAutoInit, strictAutoCnt := buildPsiphonProtocolPlanWithStrictHint("auto", "auto", "QUIC-OSSH", true)
	if len(strictAutoLim) != 1 || strictAutoLim[0] != "QUIC-OSSH" || len(strictAutoInit) != 0 || strictAutoCnt != 0 {
		t.Fatalf("expected Phase 0 strictHint to lock [QUIC-OSSH], got lim=%v init=%v cnt=%d", strictAutoLim, strictAutoInit, strictAutoCnt)
	}
	limCdn, _, _ := buildPsiphonProtocolPlanWithHint("cdn-fronting", "auto", "FRONTED-MEEK-OSSH")
	if len(limCdn) == 0 || limCdn[0] != "FRONTED-MEEK-OSSH" {
		t.Fatalf("expected FRONTED-MEEK-OSSH promoted first in cdn-fronting plan, got %v", limCdn)
	}
	limStrictDirect, _, _ := buildPsiphonProtocolPlanWithStrictHint("direct", "tls-ossh", "FRONTED-MEEK-HTTP-OSSH", true)
	if len(limStrictDirect) != 1 || limStrictDirect[0] != "TLS-OSSH" {
		t.Fatalf("disallowed strictHint must NEVER override strict direct tls-ossh boundary, got %v", limStrictDirect)
	}

	// Verify setPreferredEdge(..., true) pins exact saved edge IP at index 0 even when seq > 0
	stopCh := make(chan struct{})
	defer close(stopCh)
	bridge, ln, _, err := startPsiphonSocks5Bridge("hyper", nil, "", stopCh)
	if err != nil {
		t.Fatalf("startPsiphonSocks5Bridge failed: %v", err)
	}
	defer ln.Close()
	defer bridge.closeAllConns()
	bridge.setOptions("turbo-steady", "auto", "fastly", "pypi.org", []string{"151.101.2.132:443", "151.101.66.132:443", "151.101.130.132:443"})
	bridge.setPreferredEdge("151.101.66.132:443", true)
	targetsExact := bridge.buildCandidateTargetsWithSeq("prod.global.ssl.fastly.net", 443, 5)
	if len(targetsExact) == 0 || targetsExact[0] != "151.101.66.132:443" {
		t.Fatalf("expected preferredEdge pinned un-rotated at index 0 for seq=5, got %v", targetsExact)
	}

	// Verify additional WARP Auto edge cases (throttled UDP vs fast MASQUE H2)
	if got := selectOptimalWarpRegime(true, 85, true, 195); got != "masque" {
		t.Fatalf("expected masque when MASQUE H2 beats throttled UDP by >65ms, got %q", got)
	}
	if got := selectOptimalWarpRegime(true, 340, false, 0); got != "severe" {
		t.Fatalf("expected severe when UDP blocked and MASQUE slow (>260ms), got %q", got)
	}
}

func TestBeastModeDeepScanAndCountryDetection(t *testing.T) {
	// 1. PsiphonBeastMode defaults to true when omitted, respects explicit false/true
	var defaultProf ClientProfile
	if !defaultProf.isPsiphonBeastMode() {
		t.Fatalf("expected nil PsiphonBeastMode to default to true")
	}
	offVal := false
	offProf := ClientProfile{PsiphonBeastMode: &offVal}
	if offProf.isPsiphonBeastMode() {
		t.Fatalf("expected explicit PsiphonBeastMode=false to return false")
	}

	// 2. Deep Scan CDN pools significantly expand candidate surface vs normal scan
	normalAuto := poolForPsiphonProviderWithMode("auto", false)
	deepAuto := poolForPsiphonProviderWithMode("auto", true)
	if len(deepAuto) <= len(normalAuto)+10 {
		t.Fatalf("expected Deep Scan auto CDN pool (%d) > normal pool (%d)+10", len(deepAuto), len(normalAuto))
	}
	normalFastly := poolForPsiphonProviderWithMode("fastly", false)
	deepFastly := poolForPsiphonProviderWithMode("fastly", true)
	if len(deepFastly) <= len(normalFastly) {
		t.Fatalf("expected Deep Scan Fastly pool (%d) > normal (%d)", len(deepFastly), len(normalFastly))
	}
	if len(warpDeepScanExtraEndpoints) < 15 {
		t.Fatalf("expected expanded warpDeepScanExtraEndpoints list, got %d", len(warpDeepScanExtraEndpoints))
	}

	// 3. Exit country trace parser extracts 2-letter ISO codes and rejects XX/T1
	sampleTrace := "fl=12f34\nh=1.1.1.1\nip=1.2.3.4\nts=1700000000\nloc=DE\ncolo=FRA\n"
	if cc := parseCloudflareTraceCountry(sampleTrace); cc != "DE" {
		t.Fatalf("expected loc=DE from trace, got %q", cc)
	}
	if cc := parseCloudflareTraceCountry("loc=XX\n"); cc != "" {
		t.Fatalf("expected XX to be rejected, got %q", cc)
	}
	if cc := parseCloudflareTraceCountry("loc=T1\n"); cc != "" {
		t.Fatalf("expected T1 (Tor/unknown) to be rejected, got %q", cc)
	}

	// 4. Stats JSON exposes country_code and returns idle safely when stopping
	statsRaw := GetStatsJSON()
	if !strings.Contains(statsRaw, `"country_code"`) {
		t.Fatalf("expected country_code field in GetStatsJSON: %s", statsRaw)
	}
	dummy := &Engine{stopCh: make(chan struct{})}
	dummy.running.Store(true)
	dummy.stopping.Store(true)
	activeMu.Lock()
	prev := activeEngine
	activeEngine = dummy
	activeMu.Unlock()
	stoppingStats := GetStatsJSON()
	activeMu.Lock()
	activeEngine = prev
	activeMu.Unlock()
	if !strings.Contains(stoppingStats, `"connect_state":"idle"`) {
		t.Fatalf("expected idle stats when Engine.stopping=true, got %s", stoppingStats)
	}

	warpDeepRaw := ScanWarpEndpointsDeepJSON("", "", true)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(warpDeepRaw), &parsed); err != nil {
		t.Fatalf("ScanWarpEndpointsDeepJSON returned invalid JSON: %v", err)
	}
}

func TestDirectAetherMasqueCandidatePriorityAndPipe(t *testing.T) {
	// 1. Default candidate list starts with CluvexStudio/Aether verified gateway 162.159.199.186:443
	defaultCands := buildMciMasqueCandidateList("162.159.198.2")
	if len(defaultCands) < 4 || defaultCands[0] != "162.159.199.186:443" {
		t.Fatalf("expected verified Aether gateway index 0 = 162.159.199.186:443, got %v", defaultCands)
	}
	if !containsStringFold(defaultCands, "104.28.214.161:443") {
		t.Fatalf("expected 104.28.214.161:443 retained in fallback pool, got %v", defaultCands)
	}

	// 2. Explicit user/saved endpoint is honored strictly at index 0
	cands := buildMciMasqueCandidateList("162.159.198.2", "104.28.214.161:443")
	if len(cands) < 4 || cands[0] != "104.28.214.161:443" {
		t.Fatalf("expected explicit preferred endpoint at index 0, got %v", cands)
	}

	// 3. mciCapsulePipe buffers consecutive writes cleanly without blocking writer and returns EOF on Close
	p := newMciCapsulePipe()
	n1, err1 := p.Write([]byte("abc"))
	n2, err2 := p.Write([]byte("defg"))
	if err1 != nil || err2 != nil || n1 != 3 || n2 != 4 {
		t.Fatalf("unexpected write results: (%d,%v) (%d,%v)", n1, err1, n2, err2)
	}
	var out [16]byte
	rn, rErr := p.Read(out[:])
	if rErr != nil || string(out[:rn]) != "abcdefg" {
		t.Fatalf("expected coalesced 'abcdefg', got %q err=%v", string(out[:rn]), rErr)
	}
	_ = p.Close()
	if _, errClosed := p.Write([]byte("x")); errClosed == nil {
		t.Fatalf("expected Write on closed pipe to return error")
	}
	if _, errEOF := p.Read(out[:]); errEOF == nil {
		t.Fatalf("expected Read on closed empty pipe to return EOF")
	}

	// 4. stripMciDatagramContext strips leading 0x00 Context-ID varint AND accepts raw IP packets
	rawIPv4 := make([]byte, 20)
	rawIPv4[0] = 0x45
	withCtx := append([]byte{0x00}, rawIPv4...)
	stripped, okStrip := stripMciDatagramContext(withCtx)
	if !okStrip || len(stripped) != 20 || stripped[0] != 0x45 {
		t.Fatalf("expected 0x00 Context-ID stripped leaving 20B IPv4, got ok=%v len=%d", okStrip, len(stripped))
	}
	directIP, okDirect := stripMciDatagramContext(rawIPv4)
	if !okDirect || len(directIP) != 20 || directIP[0] != 0x45 {
		t.Fatalf("expected raw IPv4 passthrough, got ok=%v len=%d", okDirect, len(directIP))
	}
	if _, okBad := stripMciDatagramContext([]byte{0x01, 0x45}); okBad {
		t.Fatalf("expected short/invalid context payload to be rejected")
	}

	// 5. SNI resolution and SPKI pinning verification
	if got := resolveAetherMasqueSni(""); got != "www.cloudflare.com" {
		t.Fatalf("expected default SNI www.cloudflare.com, got %q", got)
	}
	if got := resolveAetherMasqueSni("cloudflare-dns.com"); got != "www.cloudflare.com" {
		t.Fatalf("expected stale cloudflare-dns.com normalized to www.cloudflare.com, got %q", got)
	}
	if got := resolveAetherMasqueSni("speed.cloudflare.com"); got != "speed.cloudflare.com" {
		t.Fatalf("expected explicit SNI preserved, got %q", got)
	}
	if len(aetherMasquePins) != 3 {
		t.Fatalf("expected 3 Cloudflare MASQUE SPKI pins, got %d", len(aetherMasquePins))
	}
	if err := verifyMasquePeerSpki(nil, nil); err == nil {
		t.Fatalf("expected empty peer certs to fail SPKI pin check")
	}

	// 5b. Core (23 SNIs) vs Deep MASQUE SNI (2000+) rotation vs custom masque_sni override & IPv6 dial list
	candsCore, isCustomCore := resolveAetherMasqueSniCandidates("", "")
	if isCustomCore || len(candsCore) < 24 || len(candsCore) >= 100 || candsCore[0] != "www.cloudflare.com" {
		t.Fatalf("expected core ~25 SNIs when deepSni=false, got custom=%v len=%d", isCustomCore, len(candsCore))
	}
	candsEmpty, isCustomEmpty := resolveAetherMasqueSniCandidatesWithDeep("", "", true)
	if isCustomEmpty || len(candsEmpty) < 1000 || candsEmpty[0] != "www.cloudflare.com" {
		t.Fatalf("expected default + 1000+ whitelisted SNIs when deepSni=true, got custom=%v len=%d", isCustomEmpty, len(candsEmpty))
	}
	for _, mustDomain := range []string{"chatgpt.com", "speedtest.net", "npmjs.com", "github.com", "samsung.com", "qaraati.ir"} {
		if !containsStringFold(candsEmpty, mustDomain) {
			t.Fatalf("expected whitelisted MASQUE SNI %q in candidates", mustDomain)
		}
	}
	candsCustom, isCustomSet := resolveAetherMasqueSniCandidates("chatgpt.com, github.com", "")
	if !isCustomSet || len(candsCustom) != 2 || candsCustom[0] != "chatgpt.com" || candsCustom[1] != "github.com" {
		t.Fatalf("expected custom masque_sni override respected, got custom=%v cands=%v", isCustomSet, candsCustom)
	}
	testEng := &Engine{stopCh: make(chan struct{})}
	mixedDial := testEng.buildAetherMaskDialList(&mciMasqueIdentity{endpoints: []string{"162.159.199.186:443"}, ipv6Endpoints: []string{"[2606:4700:d0::a29f:c6b7]:443"}}, "")
	if len(mixedDial) < 12 {
		t.Fatalf("expected mixed IPv4/IPv6 MASQUE dial list, got %v", mixedDial)
	}
	for i, ep := range mixedDial[:6] {
		if isIPv6MaskEndpoint(ep) {
			t.Fatalf("expected initial batch of 6 to prioritize IPv4, got IPv6 %s at index %d (%v)", ep, i, mixedDial[:6])
		}
	}
	hasV6 := false
	for _, ep := range mixedDial[6:12] {
		if isIPv6MaskEndpoint(ep) {
			hasV6 = true
			break
		}
	}
	if !hasV6 {
		t.Fatalf("expected IPv6 endpoint interleaved after initial IPv4 batch in MASQUE dial list, got %v", mixedDial[:12])
	}
	v6OnlyEng := &Engine{stopCh: make(chan struct{}), profile: ClientProfile{WarpIPMode: "ipv6"}}
	v6OnlyDial := v6OnlyEng.buildAetherMaskDialList(&mciMasqueIdentity{endpoints: []string{"162.159.199.186:443"}, ipv6Endpoints: []string{"[2606:4700:d0::a29f:c6b7]:443"}}, "")
	if len(v6OnlyDial) == 0 {
		t.Fatalf("expected non-empty IPv6-only MASQUE dial list")
	}
	for _, ep := range v6OnlyDial {
		if !isIPv6MaskEndpoint(ep) {
			t.Fatalf("expected IPv6-only MASQUE dial list to exclude IPv4 endpoint %s", ep)
		}
	}
	v4OnlyEng := &Engine{stopCh: make(chan struct{}), profile: ClientProfile{WarpIPMode: "ipv4"}}
	v4OnlyDial := v4OnlyEng.buildAetherMaskDialList(&mciMasqueIdentity{endpoints: []string{"162.159.199.186:443"}, ipv6Endpoints: []string{"[2606:4700:d0::a29f:c6b7]:443"}}, "")
	if len(v4OnlyDial) == 0 {
		t.Fatalf("expected non-empty IPv4-only MASQUE dial list")
	}
	for _, ep := range v4OnlyDial {
		if isIPv6MaskEndpoint(ep) {
			t.Fatalf("expected IPv4-only MASQUE dial list to exclude IPv6 endpoint %s", ep)
		}
	}

	// 6. hasTcpOnlyActiveMasqueLeg only drops UDP:443 when active legs are H2-only
	engTcp := &Engine{stopCh: make(chan struct{})}
	engTcp.mciLegs = []*mciSwarmLeg{{id: "h2-1", kind: "masque", subProto: "h2"}}
	if !engTcp.hasTcpOnlyActiveMasqueLeg() {
		t.Fatalf("expected H2-only MASQUE leg to drop direct UDP:443")
	}
	engH3 := &Engine{stopCh: make(chan struct{})}
	engH3.mciLegs = []*mciSwarmLeg{{id: "h3-1", kind: "masque", subProto: "h3"}}
	if engH3.hasTcpOnlyActiveMasqueLeg() {
		t.Fatalf("expected H3 QUIC MASQUE leg to allow tunneled UDP:443")
	}

	// 7. Psiphon tunneled DNS wire key & Iran DPI 10.10.34.x sinkhole filter
	dnsQ := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x06, 'g', 'o', 'o', 'g', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	if key := dnsWireQuestionKey(dnsQ); key == "" {
		t.Fatalf("expected non-empty DNS wire question key")
	}
	sinkResp := append([]byte(nil), dnsQ...)
	sinkResp[2] = 0x81
	sinkResp[3] = 0x80
	sinkResp[7] = 1
	sinkResp = append(sinkResp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 10, 34, 35)
	if !dnsWireHasSinkholeIP(sinkResp) {
		t.Fatalf("expected 10.10.34.35 A record flagged as ISP sinkhole")
	}
	cleanResp := append([]byte(nil), sinkResp[:len(sinkResp)-4]...)
	cleanResp = append(cleanResp, 142, 250, 185, 78)
	if dnsWireHasSinkholeIP(cleanResp) {
		t.Fatalf("clean public A record falsely flagged as sinkhole")
	}
}

func TestPsiphonViaAetherChaining(t *testing.T) {
	// 1. PsiphonViaAether defaults to true when nil/omitted, respects explicit false/true
	var defaultProf ClientProfile
	if !defaultProf.isPsiphonViaAether() {
		t.Fatalf("expected nil PsiphonViaAether to default to true")
	}
	offVal := false
	offProf := ClientProfile{PsiphonViaAether: &offVal}
	if offProf.isPsiphonViaAether() {
		t.Fatalf("expected explicit PsiphonViaAether=false to return false")
	}
	onVal := true
	onProf := ClientProfile{PsiphonViaAether: &onVal}
	if !onProf.isPsiphonViaAether() {
		t.Fatalf("expected explicit PsiphonViaAether=true to return true")
	}

	// 2. TCP-over-SOCKS5 protocol plan filters UDP-only QUIC/WebRTC protocols when viaAether=true
	limAuto, initAuto, _ := buildPsiphonProtocolPlanForChain("auto", "auto", "auto", "", false, true)
	if len(limAuto) == 0 || containsStringFold(limAuto, "QUIC-OSSH") || containsStringFold(limAuto, "FRONTED-MEEK-QUIC-OSSH") {
		t.Fatalf("expected viaAether auto plan to keep TCP-only protocols without QUIC/WebRTC, got %v", limAuto)
	}
	if !containsStringFold(limAuto, "TLS-OSSH") || !containsStringFold(limAuto, "FRONTED-MEEK-OSSH") {
		t.Fatalf("expected TCP TLS-OSSH and FRONTED-MEEK-OSSH preserved in viaAether plan, got %v (init=%v)", limAuto, initAuto)
	}
	limDirectQuic, _, _ := buildPsiphonProtocolPlanForChain("direct", "quic-obfs", "auto", "", false, true)
	if len(limDirectQuic) == 0 || limDirectQuic[0] != "TLS-OSSH" || containsStringFold(limDirectQuic, "QUIC-OSSH") {
		t.Fatalf("expected direct quic-obfs fallback to TCP protocols led by TLS-OSSH when viaAether=true, got %v", limDirectQuic)
	}
	limCdnQuic, _, _ := buildPsiphonProtocolPlanForChain("cdn-fronting", "auto", "FRONTED-MEEK-QUIC-OSSH", "", false, true)
	if len(limCdnQuic) == 0 || !containsStringFold(limCdnQuic, "FRONTED-MEEK-OSSH") || containsStringFold(limCdnQuic, "FRONTED-MEEK-QUIC-OSSH") {
		t.Fatalf("expected FRONTED-MEEK-QUIC-OSSH fallback to TCP fronted protocols when viaAether=true, got %v", limCdnQuic)
	}
	limConduit, _, _ := buildPsiphonProtocolPlanForChain("conduit", "auto", "auto", "", false, true)
	if containsStringFold(limConduit, "INPROXY-WEBRTC-OSSH") || containsStringFold(limConduit, "INPROXY-WEBRTC-QUIC-OSSH") {
		t.Fatalf("expected conduit under viaAether to avoid WebRTC UDP protocols, got %v", limConduit)
	}

	// 3. UpstreamProxyURL forces SOCKS5 bridge URL unconditionally when viaAether=true
	ap := netip.MustParseAddrPort("127.0.0.1:41234")
	if got := psiphonUpstreamProxyURLForChain("direct", "quic-obfs", "auto", ap, true); got != "socks5://127.0.0.1:41234" {
		t.Fatalf("expected viaAether upstream socks5 URL even for quic-obfs, got %q", got)
	}
	if got := psiphonUpstreamProxyURLForChain("cdn-fronting", "auto", "FRONTED-MEEK-QUIC-OSSH", ap, true); got != "socks5://127.0.0.1:41234" {
		t.Fatalf("expected viaAether upstream socks5 URL even for FRONTED-MEEK-QUIC-OSSH, got %q", got)
	}
	if got := psiphonUpstreamProxyURLForChain("direct", "quic-obfs", "auto", ap, false); got != "" {
		t.Fatalf("expected direct quic-obfs with viaAether=false to bypass SOCKS5 proxy, got %q", got)
	}

	// 4. Last-good compatibility isolates viaAether vs standalone Psiphon caches
	savedViaAether := psiphonLastGoodConfig{
		Mode:           "auto",
		DirectProto:    "auto",
		TunnelProtocol: "TLS-OSSH",
		ServerRegion:   "DE",
		ViaAether:      true,
	}
	if !isPsiphonLastGoodCompatibleWithChain("auto", "auto", "auto", "auto", "", "DE", true, savedViaAether) {
		t.Fatalf("matching viaAether=true saved config should be compatible")
	}
	if isPsiphonLastGoodCompatibleWithChain("auto", "auto", "auto", "auto", "", "DE", false, savedViaAether) {
		t.Fatalf("standalone Psiphon (viaAether=false) must reject cached viaAether=true entry")
	}

	// 5. Psiphon regime mapping for child Aether upstream
	if got := mapPsiphonRegimeToAether("blackout", true); got != "blackout" {
		t.Fatalf("expected blackout mapped to blackout, got %q", got)
	}
	if got := mapPsiphonRegimeToAether("hyper", false); got != "auto" {
		t.Fatalf("expected hyper without deepScan mapped to auto, got %q", got)
	}
	if got := mapPsiphonRegimeToAether("hyper", true); got != "severe" {
		t.Fatalf("expected hyper with deepScan mapped to severe, got %q", got)
	}

	// 6. Stopping an isolated child upstream Engine must preserve global TUN activeSocksTarget
	activeSocksTarget.Store("127.0.0.1:19999")
	defer activeSocksTarget.Store("")
	child := &Engine{
		stopCh:          make(chan struct{}),
		clientConns:     make(map[net.Conn]struct{}),
		isChildUpstream: true,
		profile:         ClientProfile{Mode: "aether"},
	}
	child.running.Store(true)
	child.Stop()
	if got := activeSocksTarget.Load(); got != "127.0.0.1:19999" {
		t.Fatalf("child Engine.Stop must not clear global activeSocksTarget, got %q", got)
	}
}

func TestIkev2StrongSwanEngine(t *testing.T) {
	// 1. Default ViaAether=true, AutoCA=true, and profile parsing (no unintended Sni -> ServerIdentity overwrite when Ikev2Host is set)
	var defaultProf ClientProfile
	if !defaultProf.isIkev2ViaAether() || !defaultProf.isIkev2AutoCA() {
		t.Fatalf("expected nil Ikev2ViaAether and Ikev2AutoCA to default to true")
	}
	if !isIkev2Mode("ikev2") || !isIkev2Mode("relay") || !isIkev2Mode("ikev2-eap") || isIkev2Mode("aether") {
		t.Fatalf("unexpected isIkev2Mode classification")
	}
	off := false
	parsedCfg, pErr := parseIkev2ConfigFromProfile(ClientProfile{
		Mode:                "ikev2",
		Ikev2Host:           "198.51.100.10",
		Ikev2Port:           500,
		Sni:                 "198.51.100.10",
		Ikev2ServerIdentity: "",
		Ikev2User:           "alice",
		Ikev2Pass:           "secret#123",
		Ikev2ViaAether:      &off,
		Ikev2AutoCA:         &off,
		Ikev2CaHashesHex:    "00112233445566778899aabbccddeeff00112233,aabbccddeeff00112233445566778899aabbccdd",
	})
	if pErr != nil {
		t.Fatalf("parseIkev2ConfigFromProfile failed: %v", pErr)
	}
	if parsedCfg.ViaAether || parsedCfg.AutoCA || parsedCfg.MTU != 1260 || parsedCfg.Port != 500 || parsedCfg.ServerIdentity != "" || len(parsedCfg.CaHashes) != 2 {
		t.Fatalf("unexpected parsed IKEv2 config: %+v", parsedCfg)
	}

	// 2. RFC 1320 MD4 & RFC 2759 §9.2 MS-CHAPv2 test vectors + EAP-MSCHAPv2 MSK SendKey|RecvKey order
	md4ABC := md4Sum([]byte("abc"))
	if got := hex.EncodeToString(md4ABC[:]); got != "a448017aaf21d8525fc10ae87aa6729d" {
		t.Fatalf("MD4('abc') mismatch: got %s", got)
	}
	// RFC 2759 §9.2 exact vector
	ntHashRFC := ntPasswordHash("clientPass")
	if got := hex.EncodeToString(ntHashRFC[:]); got != "44ebba8d5312b8d611474411f56989ae" {
		t.Fatalf("RFC 2759 NtPasswordHash mismatch: got %s", got)
	}
	authChalRFC, _ := hex.DecodeString("5b5d7c7d7b3f2f3e3c2c602132262628")
	peerChalRFC, _ := hex.DecodeString("21402324255e262a28295f2b3a337c7e")
	chalHashRFC := mschapv2ChallengeHash(peerChalRFC, authChalRFC, "User")
	if got := hex.EncodeToString(chalHashRFC[:]); got != "d02e4386bce91226" {
		t.Fatalf("RFC 2759 ChallengeHash mismatch: got %s", got)
	}
	ntRespRFC, ntHashHashRFC := mschapv2NtResponse(authChalRFC, peerChalRFC, "User", "clientPass")
	if got := hex.EncodeToString(ntRespRFC[:]); got != "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df" {
		t.Fatalf("RFC 2759 NtResponse mismatch: got %s", got)
	}
	msk := mschapv2MasterSessionKey(ntHashHashRFC, ntRespRFC)
	if len(msk) != 64 || bytes.Equal(msk[:32], make([]byte, 32)) || !bytes.Equal(msk[32:], make([]byte, 32)) {
		t.Fatalf("unexpected MS-CHAPv2 MSK structure")
	}
	// Verify peer SendKey is in msk[0:16] and peer RecvKey is in msk[16:32] per RFC 3079 + wpa_supplicant/strongSwan
	mskSHA := sha1.New()
	mskSHA.Write(ntHashHashRFC[:])
	mskSHA.Write(ntRespRFC[:])
	mskSHA.Write([]byte("This is the MPPE Master Key"))
	mppeMaster := mskSHA.Sum(nil)[:16]
	var pad1, pad2 [40]byte
	for i := range pad2 {
		pad2[i] = 0xF2
	}
	sendSHA := sha1.New()
	sendSHA.Write(mppeMaster)
	sendSHA.Write(pad1[:])
	sendSHA.Write([]byte("On the client side, this is the send key; on the server side, it is the receive key."))
	sendSHA.Write(pad2[:])
	expectedSendKey := sendSHA.Sum(nil)[:16]
	if !bytes.Equal(msk[0:16], expectedSendKey) {
		t.Fatalf("EAP-MSCHAPv2 MSK[0:16] must be client SendKey (got %x, want %x)", msk[0:16], expectedSendKey)
	}
	if okResp := mschapv2AuthenticatorResponse(ntHashHashRFC, ntRespRFC, peerChalRFC, authChalRFC, "User"); okResp != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Fatalf("RFC 2759 AuthenticatorResponse mismatch: got %q", okResp)
	}

	// 3. IKE SK encrypt/decrypt roundtrip + RFC 7383 SKF outbound fragmentation + reassembly
	suiteGCM := ikeCipherSuite{
		EncrID:      ikeEncrAESGCM16,
		IsAEAD:      true,
		EncrKeyLen:  32,
		EncrSaltLen: 4,
		PRFID:       ikePRFHMACSHA256,
		PRFKeyLen:   32,
		DHGroup:     ikeDHECP256,
	}
	dh1, err := generateIKEDHKeyPair(ikeDHECP256)
	if err != nil {
		t.Fatalf("ECP256 keygen failed: %v", err)
	}
	dh2, err := generateIKEDHKeyPair(ikeDHECP256)
	if err != nil {
		t.Fatalf("ECP256 keygen failed: %v", err)
	}
	sec1, err := dh1.Secret(dh2.Pub)
	if err != nil {
		t.Fatalf("ECP256 ECDH failed: %v", err)
	}
	spiI := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	spiR := [8]byte{9, 10, 11, 12, 13, 14, 15, 16}
	ni := bytes.Repeat([]byte{0xaa}, 32)
	nr := bytes.Repeat([]byte{0xbb}, 32)
	ikeKeys, err := deriveIKESAKeys(suiteGCM, spiI, spiR, ni, nr, sec1)
	if err != nil {
		t.Fatalf("deriveIKESAKeys failed: %v", err)
	}
	msgPayloads := []ikePayload{{Type: ikePayloadNonce, Body: []byte("hello-strongswan")}}
	wirePkt, err := encryptIKEMessage(ikeKeys, spiI, spiR, ikeExchangeInformational, ikeFlagInitiator, 42, msgPayloads)
	if err != nil {
		t.Fatalf("encryptIKEMessage failed: %v", err)
	}
	decPkt, err := decryptIKEMessage(ikeKeys, wirePkt, false)
	if err != nil {
		t.Fatalf("decryptIKEMessage failed: %v", err)
	}
	parsedInner, err := parseIKEPayloads(decPkt.FirstInnerType, decPkt.PlainBytes)
	if err != nil || len(parsedInner) != 1 || string(parsedInner[0].Body) != "hello-strongswan" {
		t.Fatalf("SK roundtrip payload mismatch: err=%v payloads=%+v", err, parsedInner)
	}

	// Build a large CERTREQ payload (~160 CA SPKI hashes = 3201 bytes) and verify RFC 7383 SKF fragmentation
	var fakeHashes [][]byte
	for i := 0; i < 160; i++ {
		h := sha1.Sum([]byte{byte(i), byte(i >> 4), 'c', 'a'})
		fakeHashes = append(fakeHashes, h[:])
	}
	certReqBytes := buildCERTREQPayload(fakeHashes, 200)
	if len(certReqBytes) != 1+160*20 || certReqBytes[0] != 4 {
		t.Fatalf("unexpected CERTREQ payload length/type: len=%d type=%d", len(certReqBytes), certReqBytes[0])
	}
	fragPayloads := []ikePayload{
		{Type: ikePayloadIDi, Body: buildIDBody("purevpn0s12838962", false)},
		{Type: ikePayloadCERTREQ, Body: certReqBytes},
	}
	fragPkts, fErr := encryptIKEMessageMaybeFragmented(ikeKeys, spiI, spiR, ikeExchangeAuth, ikeFlagInitiator, 1, fragPayloads, 1080, true)
	if fErr != nil || len(fragPkts) < 3 {
		t.Fatalf("expected >=3 SKF fragments under 1080B limit, got %d err=%v", len(fragPkts), fErr)
	}
	var reassembled bytes.Buffer
	var firstInnerType uint8
	for idx, pkt := range fragPkts {
		if len(pkt) > 1080 {
			t.Fatalf("SKF fragment %d exceeded maxOuterLen: %d", idx+1, len(pkt))
		}
		dp, dErr := decryptIKEMessage(ikeKeys, pkt, false)
		if dErr != nil || !dp.IsFragment || int(dp.FragNum) != idx+1 || int(dp.TotalFrags) != len(fragPkts) {
			t.Fatalf("SKF fragment %d decrypt mismatch: err=%v dp=%+v", idx+1, dErr, dp)
		}
		if dp.FragNum == 1 {
			firstInnerType = dp.FirstInnerType
		}
		reassembled.Write(dp.PlainBytes)
	}
	decodedFragPayloads, pFragErr := parseIKEPayloads(firstInnerType, reassembled.Bytes())
	if pFragErr != nil || len(decodedFragPayloads) != 2 || decodedFragPayloads[1].Type != ikePayloadCERTREQ || !bytes.Equal(decodedFragPayloads[1].Body, certReqBytes) {
		t.Fatalf("SKF reassembled CERTREQ mismatch: err=%v count=%d", pFragErr, len(decodedFragPayloads))
	}

	// 4. Auto-CA server certificate verification (root chain + ExtKeyUsageAny + ServerIdentity match)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test-Root-CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "pointtoserver.com"},
		DNSNames:              []string{"pointtoserver.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageIPSECEndSystem},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 8, 2, 2}},
		BasicConstraintsValid: true,
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvCert, _ := x509.ParseCertificate(srvDER)
	testPool := x509.NewCertPool()
	testPool.AddCert(caCert)
	if err := verifyIkev2ServerCertificateChain(srvCert, []*x509.Certificate{srvCert}, ikev2ClientConfig{
		Host: "149.88.19.9", ServerIdentity: "pointtoserver.com", AutoCA: true,
	}, testPool); err != nil {
		t.Fatalf("expected valid IKEv2 cert chain verification to pass, got: %v", err)
	}
	if err := verifyIkev2ServerCertificateChain(srvCert, []*x509.Certificate{srvCert}, ikev2ClientConfig{
		Host: "149.88.19.9", ServerIdentity: "wrong.example.com", AutoCA: true,
	}, testPool); err == nil {
		t.Fatalf("expected ServerIdentity mismatch to fail under AutoCA=true")
	}
	if err := verifyIkev2ServerCertificateChain(srvCert, []*x509.Certificate{srvCert}, ikev2ClientConfig{
		Host: "149.88.19.9", ServerIdentity: "wrong.example.com", AutoCA: false,
	}, x509.NewCertPool()); err != nil {
		t.Fatalf("expected AutoCA=false to skip CA chain/identity check, got: %v", err)
	}

	// 5. ESP encrypt/decrypt (ChaCha20-Poly1305 & AES-CBC+HMAC) & anti-replay window
	chachaKeyMat := bytes.Repeat([]byte{0x42}, 36)
	txChaCha, err := newESPSA(0xdeadbeef, ikeEncrChaCha20Poly1305, chachaKeyMat, 0, nil)
	if err != nil {
		t.Fatalf("newESPSA ChaCha tx failed: %v", err)
	}
	rxChaCha, err := newESPSA(0xdeadbeef, ikeEncrChaCha20Poly1305, chachaKeyMat, 0, nil)
	if err != nil {
		t.Fatalf("newESPSA ChaCha rx failed: %v", err)
	}
	fakeIP := make([]byte, 28)
	fakeIP[0] = 0x45
	binary.BigEndian.PutUint16(fakeIP[2:4], uint16(len(fakeIP)))
	espWire, err := txChaCha.encryptPacket(fakeIP)
	if err != nil {
		t.Fatalf("ESP ChaCha encrypt failed: %v", err)
	}
	decIP, nextProto, err := rxChaCha.decryptPacket(espWire)
	if err != nil || nextProto != 4 || !bytes.Equal(decIP, fakeIP) {
		t.Fatalf("ESP ChaCha decrypt failed: err=%v proto=%d", err, nextProto)
	}
	if _, _, dupErr := rxChaCha.decryptPacket(espWire); dupErr == nil {
		t.Fatalf("ESP anti-replay failed duplicate rejection")
	}

	cbcKey := bytes.Repeat([]byte{0x55}, 16)
	cbcAuth := bytes.Repeat([]byte{0x77}, 32)
	txCBC, err := newESPSA(0x11223344, ikeEncrAESCBC, cbcKey, ikeAuthHMACSHA256_128, cbcAuth)
	if err != nil {
		t.Fatalf("newESPSA CBC tx failed: %v", err)
	}
	rxCBC, err := newESPSA(0x11223344, ikeEncrAESCBC, cbcKey, ikeAuthHMACSHA256_128, cbcAuth)
	if err != nil {
		t.Fatalf("newESPSA CBC rx failed: %v", err)
	}
	cbcWire, err := txCBC.encryptPacket(fakeIP)
	if err != nil {
		t.Fatalf("ESP CBC encrypt failed: %v", err)
	}
	decCBC, protoCBC, err := rxCBC.decryptPacket(cbcWire)
	if err != nil || protoCBC != 4 || !bytes.Equal(decCBC, fakeIP) {
		t.Fatalf("ESP CBC decrypt failed: err=%v proto=%d", err, protoCBC)
	}
	if _, _, err := deriveESPKeymat(ikeKeys.SKd, ikeKeys.Suite.PRFID, ni, nr, ikeEncrAESGCM16, 16, 0, 111, 222); err != nil {
		t.Fatalf("deriveESPKeymat failed: %v", err)
	}

	// 6. TestProxyDelayJSON validates missing fields cleanly without crash
	delayErrJSON := TestProxyDelayJSON(`{"mode":"ikev2","ikev2_host":"","ikev2_user":"u","ikev2_pass":"p","ikev2_via_aether":false}`)
	var delayOut struct {
		Ok    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if uErr := json.Unmarshal([]byte(delayErrJSON), &delayOut); uErr != nil || delayOut.Ok || delayOut.Error == "" {
		t.Fatalf("expected invalid IKEv2 delay test error, got %s", delayErrJSON)
	}
}

func TestV2rayAndIkev2AutoRegimeSelection(t *testing.T) {
	// 1. V2Ray auto regime generates primary + tlshello + 1-3 fragment candidates for TLS outbounds
	rawTLS := `{"inbounds":[{"listen":"127.0.0.1","port":10808,"protocol":"socks"}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"188.114.97.3","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"cdn.example.org"}}},{"tag":"direct","protocol":"freedom"}]}`
	autoCands := buildXrayAdaptiveCandidateConfigs(rawTLS, "auto", 10999)
	if len(autoCands) != 3 {
		t.Fatalf("expected 3 adaptive candidates for auto TLS V2Ray, got %d", len(autoCands))
	}
	if !strings.Contains(autoCands[1].ConfigJSON, `"dialerProxy":"fragment"`) || !strings.Contains(autoCands[1].ConfigJSON, `"tlshello"`) {
		t.Fatalf("expected tlshello fragment candidate, got %s", autoCands[1].ConfigJSON)
	}
	if !strings.Contains(autoCands[2].ConfigJSON, `"1-3"`) {
		t.Fatalf("expected severe 1-3 fragment candidate, got %s", autoCands[2].ConfigJSON)
	}

	// Non-auto regime stays single config
	stdCands := buildXrayAdaptiveCandidateConfigs(rawTLS, "standard", 10999)
	if len(stdCands) != 1 {
		t.Fatalf("expected 1 candidate for standard V2Ray, got %d", len(stdCands))
	}

	// REALITY outbound should never be modified by fragment injection even under auto
	rawReality := `{"inbounds":[{"listen":"127.0.0.1","port":10808,"protocol":"socks"}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"188.114.97.3","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"www.cloudflare.com","publicKey":"abc"}}}]} `
	realityCands := buildXrayAdaptiveCandidateConfigs(rawReality, "auto", 10999)
	if len(realityCands) != 1 {
		t.Fatalf("expected REALITY outbound to stay unfragmented (1 candidate), got %d", len(realityCands))
	}

	// 2. IKEv2 auto network plan resolves Aether sub-regime, alternate ports, and progressive SKF limits
	subNormal, ports1, frags1 := selectAutoIkev2NetworkPlan(true, true, false)
	if subNormal != "normal" || len(ports1) < 2 || frags1[0] != 1220 || frags1[1] >= frags1[0] {
		t.Fatalf("unexpected auto plan (edgeReachable=true, viaAether=true): %s %v %v", subNormal, ports1, frags1)
	}
	subBlocked, ports2, frags2 := selectAutoIkev2NetworkPlan(false, false, false)
	if subBlocked != "auto" || len(ports2) < 2 || frags2[0] != 1080 || frags2[2] >= frags2[1] {
		t.Fatalf("unexpected auto plan (edgeReachable=false, direct): %s %v %v", subBlocked, ports2, frags2)
	}
	subDeep, _, _ := selectAutoIkev2NetworkPlan(true, true, true)
	if subDeep != "severe" {
		t.Fatalf("expected deepScan=true to select severe Aether sub-regime, got %s", subDeep)
	}
	ikCfgDirect, err := parseIkev2ConfigFromProfile(ClientProfile{Ikev2Host: "1.2.3.4", Ikev2User: "u", Ikev2Pass: "p", Ikev2ViaAether: new(bool)})
	if err != nil || ikCfgDirect.MTU != 1260 {
		t.Fatalf("expected direct IKEv2 MTU=1260, got mtu=%d err=%v", ikCfgDirect.MTU, err)
	}
	viaTrue := true
	ikCfgAether, err := parseIkev2ConfigFromProfile(ClientProfile{Ikev2Host: "1.2.3.4", Ikev2User: "u", Ikev2Pass: "p", Ikev2ViaAether: &viaTrue})
	if err != nil || ikCfgAether.MTU != 1140 || ikCfgAether.AntiThrottle {
		t.Fatalf("expected Aether IKEv2 MTU=1140 and AntiThrottle=false, got mtu=%d anti=%v err=%v", ikCfgAether.MTU, ikCfgAether.AntiThrottle, err)
	}
	ikCfgFlow, err := parseIkev2ConfigFromProfile(ClientProfile{Regime: "flow-rotate", Ikev2Host: "1.2.3.4", Ikev2User: "u", Ikev2Pass: "p", Ikev2ViaAether: new(bool)})
	if err != nil || !ikCfgFlow.FlowRotate || !ikCfgFlow.AntiThrottle || ikCfgFlow.MTU != 1220 || ikCfgFlow.MaxWireIKE != 1060 {
		t.Fatalf("expected flow-rotate IKEv2 direct MTU=1220 MaxWireIKE=1060 FlowRotate=true, got %+v err=%v", ikCfgFlow, err)
	}
	ikCfgFlowAether, err := parseIkev2ConfigFromProfile(ClientProfile{Regime: "flow-rotate", Ikev2Host: "1.2.3.4", Ikev2User: "u", Ikev2Pass: "p", Ikev2ViaAether: &viaTrue})
	if err != nil || !ikCfgFlowAether.FlowRotate || !ikCfgFlowAether.AntiThrottle || ikCfgFlowAether.MTU != 1120 || ikCfgFlowAether.MaxWireIKE != 1060 {
		t.Fatalf("expected flow-rotate IKEv2 Aether MTU=1120 MaxWireIKE=1060 FlowRotate=true, got %+v err=%v", ikCfgFlowAether, err)
	}
	ikCfgLegacy, err := parseIkev2ConfigFromProfile(ClientProfile{Regime: "anti-throttle", Ikev2Host: "1.2.3.4", Ikev2User: "u", Ikev2Pass: "p", Ikev2ViaAether: new(bool)})
	if err != nil || !ikCfgLegacy.FlowRotate {
		t.Fatalf("expected legacy anti-throttle regime to migrate seamlessly to FlowRotate=true, got %+v err=%v", ikCfgLegacy, err)
	}
	if hit, reason := shouldTriggerIkev2FlowRotate(13*time.Minute, 2*time.Minute, 120, 140, 0, 0, 0); !hit || reason != "preventive" {
		t.Fatalf("expected preventive rotation after 12m, got hit=%v reason=%q", hit, reason)
	}
	if hit, reason := shouldTriggerIkev2FlowRotate(3*time.Minute, 2*time.Minute, 100, 600, 0, 0, 0); !hit || reason != "rtt-spike" {
		t.Fatalf("expected rtt-spike rotation, got hit=%v reason=%q", hit, reason)
	}
	if hit, _ := shouldTriggerIkev2FlowRotate(15*time.Minute, 10*time.Second, 100, 900, 0, 0, 0); hit {
		t.Fatalf("expected cooldown guard to block rapid back-to-back rotations")
	}
}

func TestCustomJsonXrayConfigNormalization(t *testing.T) {
	// Single-outbound JSONC with comments, trailing commas, and string literal URL containing '//'
	singleJSONC := `{
		// Comment line before protocol
		"protocol": "vless",
		"settings": {
			"vnext": [{
				"address": "188.114.97.3",
				"port": 443,
				"users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none",}],
			}],
		},
		"streamSettings": {
			"network": "ws",
			"wsSettings": {"path": "/ws://keep-me"},
			"security": "tls",
			"tlsSettings": {"serverName": "cdn.example.org"},
		},
	}`
	prepared := prepareXrayConfigForEngine(singleJSONC, 12345)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(prepared), &parsed); err != nil {
		t.Fatalf("expected prepared custom JSONC to be valid JSON: %v\n%s", err, prepared)
	}
	inbounds, _ := parsed["inbounds"].([]any)
	if len(inbounds) == 0 {
		t.Fatalf("expected synthesized socks inbound")
	}
	firstIn := inbounds[0].(map[string]any)
	if int(firstIn["port"].(float64)) != 12345 || firstIn["listen"] != "127.0.0.1" {
		t.Fatalf("expected port 12345 and 127.0.0.1 listen, got %v", firstIn)
	}
	if !strings.Contains(prepared, `"/ws://keep-me"`) {
		t.Fatalf("expected // inside JSON string to be preserved, got %s", prepared)
	}

	// Full config with unsafe /var/log paths + wrapper object
	fullWithLog := `{"remarks":"VIP-Custom","fullConfig":{"log":{"access":"/var/log/xray/access.log","error":"/var/log/xray/error.log"},"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"188.114.97.3","port":443,"password":"secret"}]}}]}}`
	preparedLog := prepareXrayConfigForEngine(fullWithLog, 10888)
	if strings.Contains(preparedLog, "/var/log/xray/") {
		t.Fatalf("expected unsafe log paths removed, got %s", preparedLog)
	}
	if !strings.Contains(preparedLog, `"tag":"proxy"`) {
		t.Fatalf("expected missing primary outbound tag assigned to proxy, got %s", preparedLog)
	}

	// VLESS missing/auto encryption, string port, and invalid ws flow must pass xraycore.LoadConfig cleanly
	brokenVless := `{
		"outbounds": [{
			"tag": "proxy",
			"protocol": "vless",
			"settings": {
				"vnext": [{
					"address": "188.114.97.3",
					"port": "443",
					"users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "auto", "flow": "xtls-rprx-vision"}]
				}]
			},
			"streamSettings": {
				"network": "ws",
				"wsSettings": {"path": "/ws"},
				"security": "tls",
				"tlsSettings": {"serverName": "cdn.example.org", "allowInsecure": true}
			}
		}]
	}`
	preparedBrokenVless := prepareXrayConfigForEngine(brokenVless, 10899)
	if !strings.Contains(preparedBrokenVless, `"encryption":"none"`) {
		t.Fatalf("expected VLESS encryption normalized to none, got %s", preparedBrokenVless)
	}
	if strings.Contains(preparedBrokenVless, `"allowInsecure"`) {
		t.Fatalf("expected allowInsecure stripped for Xray v26 compatibility, got %s", preparedBrokenVless)
	}
	if _, err := xraycore.LoadConfig("json", strings.NewReader(preparedBrokenVless)); err != nil {
		t.Fatalf("expected normalized VLESS JSON to load in xraycore, got error: %v\n%s", err, preparedBrokenVless)
	}

	// Sing-box style VLESS outbound converts cleanly to valid Xray config
	singBoxVless := `{
		"type": "vless",
		"tag": "sb-vless",
		"server": "188.114.97.3",
		"server_port": 443,
		"uuid": "11111111-2222-3333-4444-555555555555",
		"tls": {"enabled": true, "server_name": "cdn.example.org"},
		"transport": {"type": "ws", "path": "/sb"}
	}`
	preparedSingBox := prepareXrayConfigForEngine(singBoxVless, 10901)
	if _, err := xraycore.LoadConfig("json", strings.NewReader(preparedSingBox)); err != nil {
		t.Fatalf("expected converted sing-box VLESS JSON to load in xraycore, got error: %v\n%s", err, preparedSingBox)
	}

	// TestProxyDelayJSON returns speed_kbps and stable fields even when speed_test=true fails on unreachable proxy
	if resolveProbeTimeoutMs(0) != 4500*time.Millisecond || resolveProbeTimeoutMs(500) != 1200*time.Millisecond || resolveProbeTimeoutMs(2200) != 2200*time.Millisecond {
		t.Fatalf("unexpected resolveProbeTimeoutMs clamping")
	}
	dlReq := buildDownloadRequest("cachefly.cachefly.net", "/10mb.test", "bytes=0-524287")
	if !strings.Contains(dlReq, "Range: bytes=0-524287\r\n") || !strings.Contains(dlReq, "Accept-Encoding: identity\r\n") {
		t.Fatalf("unexpected download request format: %s", dlReq)
	}
	unreachablePayload := `{"speed_test":true,"stability_check":true,"probe_timeout_ms":1400,"xray_config_json":"{\"inbounds\":[{\"listen\":\"127.0.0.1\",\"port\":10808,\"protocol\":\"socks\"}],\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"127.0.0.1\",\"port\":1,\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]}}]}"}`
	speedDelayRes := TestProxyDelayJSON(unreachablePayload)
	if !strings.Contains(speedDelayRes, `"speed_kbps"`) || !strings.Contains(speedDelayRes, `"stable"`) {
		t.Fatalf("expected TestProxyDelayJSON to return speed_kbps and stable fields, got %s", speedDelayRes)
	}
}

func TestXrayV26AndAdBlockerKillSwitch(t *testing.T) {
	// 1. VLESS XHTTP with xPaddingBytes extra, finalmask default omission, PQ encryption placeholder normalization & AdBlocker rule
	v26Xhttp := `{
		"outbounds": [{
			"tag": "proxy",
			"protocol": "vless",
			"settings": {
				"vnext": [{
					"address": "188.114.97.3",
					"port": 443,
					"users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]
				}]
			},
			"streamSettings": {
				"network": "xhttp",
				"xhttpSettings": {
					"path": "/xhttp-path",
					"host": "cdn.example.org",
					"mode": "auto",
					"extra": "{\"xPaddingBytes\":\"100-1000\"}"
				},
				"finalmask": "default",
				"security": "tls",
				"tlsSettings": {
					"serverName": "cdn.example.org",
					"allowInsecure": true,
					"verifyPeerCertInNames": ["cdn.example.org"]
				}
			}
		}]
	}`
	prepared := prepareXrayConfigForEngineWithOptions(v26Xhttp, 10912, true)
	if strings.Contains(prepared, `"finalmask":"default"`) {
		t.Fatalf("expected finalmask=default to be omitted, got %s", prepared)
	}
	if strings.Contains(prepared, `"allowInsecure"`) || strings.Contains(prepared, `"verifyPeerCertInNames"`) {
		t.Fatalf("expected removed Xray v26 TLS fields stripped/migrated, got %s", prepared)
	}
	if !strings.Contains(prepared, `"verifyPeerCertByName":"cdn.example.org"`) {
		t.Fatalf("expected verifyPeerCertByName migrated, got %s", prepared)
	}
	if !strings.Contains(prepared, `"xPaddingBytes":"100-1000"`) {
		t.Fatalf("expected xhttpSettings.extra preserved, got %s", prepared)
	}
	if !strings.Contains(prepared, `"domain:doubleclick.net"`) || !strings.Contains(prepared, `"bufferSize":512`) {
		t.Fatalf("expected AdBlocker domain rule and 512KB bufferSize, got %s", prepared)
	}
	if _, err := xraycore.LoadConfig("json", strings.NewReader(prepared)); err != nil {
		t.Fatalf("expected Xray v26 XHTTP config with AdBlocker to load cleanly: %v\n%s", err, prepared)
	}

	// 2. Preserve VLESS post-quantum encryption string intact
	pqEnc := "mlkem768x25519plus.native.0rtt.FsCSEGZQ"
	if !isValidVlessEncryption(pqEnc) {
		t.Fatalf("expected valid VLESS PQ encryption string")
	}

	// 3. Ad domain matcher & DNS NXDOMAIN builder
	if !isAdDomain("pagead2.googlesyndication.com") || !isAdDomain("analytics.yektanet.com") || isAdDomain("cloudflare.com") {
		t.Fatalf("unexpected isAdDomain classification")
	}
	q := buildDNSQueryPacket("ads.doubleclick.net", 1)
	if gotDom := extractDNSQueryDomain(q); gotDom != "ads.doubleclick.net" {
		t.Fatalf("expected ads.doubleclick.net from query, got %q", gotDom)
	}
	nx := buildDNSNXDomainResponse(q)
	if len(nx) < 12 || (nx[3]&0x0f) != 3 {
		t.Fatalf("expected NXDOMAIN (RCODE=3) response, got %x", nx)
	}

	// 4. MeasureLivePingJSON safely handles idle state without panicking
	StopTunnel()
	livePingRaw := MeasureLivePingJSON()
	var livePingObj map[string]any
	if err := json.Unmarshal([]byte(livePingRaw), &livePingObj); err != nil {
		t.Fatalf("MeasureLivePingJSON returned invalid JSON: %s (%v)", livePingRaw, err)
	}
	if okVal, _ := livePingObj["ok"].(bool); okVal {
		t.Fatalf("expected MeasureLivePingJSON ok=false when tunnel is stopped, got %s", livePingRaw)
	}
}

func TestMultiPingStabilityAndDomesticBypassAndRekey(t *testing.T) {
	// 1. Multi-ping stability rejects spiking/unstable nodes even when first ping looks fast
	avgSteady, jitterSteady, okSteady := evaluateMultiPingStability(300, 600)
	if !okSteady || avgSteady != 450 || jitterSteady != 300 {
		t.Fatalf("expected 300/600ms to be marked stable (avg=450, jitter=300), got avg=%d jitter=%d stable=%v", avgSteady, jitterSteady, okSteady)
	}
	_, _, okSpike := evaluateMultiPingStability(120, 2600)
	if okSpike {
		t.Fatalf("expected 120/2600ms latency spike to be rejected as unstable")
	}
	_, _, okHighSpike := evaluateMultiPingStability(120, 1400)
	if okHighSpike {
		t.Fatalf("expected 120/1400ms latency jump to be rejected as unstable")
	}
	_, _, okDrop := evaluateMultiPingStability(200, -1)
	if okDrop {
		t.Fatalf("expected failed second probe to be rejected as unstable")
	}

	// 2. TLS ClientHello SNI + HTTP Host sniffing for Iranian IP-literal connections
	sniName := []byte("www.digikala.com")
	var sniExt bytes.Buffer
	sniExt.Write([]byte{0x00, 0x00}) // server_name extension
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(2+1+2+len(sniName)))
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(1+2+len(sniName)))
	sniExt.WriteByte(0x00)
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sniName)))
	sniExt.Write(sniName)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // TLS 1.2 legacy version
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0x00)           // session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher suites
	body.Write([]byte{0x01, 0x00})             // compression methods
	_ = binary.Write(&body, binary.BigEndian, uint16(sniExt.Len()))
	body.Write(sniExt.Bytes())

	var clientHello bytes.Buffer
	clientHello.WriteByte(0x16)
	clientHello.Write([]byte{0x03, 0x01})
	_ = binary.Write(&clientHello, binary.BigEndian, uint16(4+body.Len()))
	clientHello.WriteByte(0x01)
	bLen := body.Len()
	clientHello.Write([]byte{byte(bLen >> 16), byte(bLen >> 8), byte(bLen)})
	clientHello.Write(body.Bytes())

	if gotSNI := extractTLSClientHelloSNI(clientHello.Bytes()); gotSNI != "www.digikala.com" {
		t.Fatalf("extractTLSClientHelloSNI expected www.digikala.com, got %q", gotSNI)
	}
	if gotHost := extractHTTPHostHeader([]byte("GET /api HTTP/1.1\r\nHost: divar.ir:80\r\n\r\n")); gotHost != "divar.ir" {
		t.Fatalf("extractHTTPHostHeader expected divar.ir, got %q", gotHost)
	}

	// 3. Iranian CIDR check excludes Telegram / Cloudflare while recognizing domestic ranges
	if !isIranianStaticPrefix("5.160.12.34") || isIranianStaticPrefix("149.154.167.91") || isIranianStaticPrefix("1.1.1.1") {
		t.Fatalf("unexpected Iranian CIDR classification")
	}
	cacheDomesticIP("198.51.100.77")
	if !isDomesticDomain("198.51.100.77", nil) || !isDomesticDomain("api.aparat.com", nil) || isDomesticDomain("web.telegram.org", nil) {
		t.Fatalf("unexpected domestic domain/IP classification")
	}

	// 4. Xray Iranian split config injects Iranian DNS & places dns-internal direct rule BEFORE proxy catch-all
	rawCfg := `{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"188.114.97.3","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none"}]}]}}]}`
	splitCfg := prepareXrayConfigForEngineWithAllOptions(rawCfg, 10944, false, true)
	dnsDirectIdx := strings.Index(splitCfg, `"178.22.122.100"`)
	dnsCatchAllIdx := strings.Index(splitCfg, `"inboundTag":["dns-internal"],"outboundTag":"proxy"`)
	if dnsDirectIdx < 0 || dnsCatchAllIdx < 0 || dnsDirectIdx > dnsCatchAllIdx {
		t.Fatalf("expected dns-internal direct rule (178.22.122.100) before proxy catch-all in %s", splitCfg)
	}
	if _, err := xraycore.LoadConfig("json", strings.NewReader(splitCfg)); err != nil {
		t.Fatalf("expected Xray domestic-split config to load cleanly: %v\n%s", err, splitCfg)
	}

	// 5. Fast TUN teardown clears active flags idempotently without blocking
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	eng.tunActive.Store(true)
	eng.closeTunAndInterruptFast()
	eng.closeTunAndInterruptFast()
	if eng.tunActive.Load() {
		t.Fatalf("expected closeTunAndInterruptFast to clear tunActive")
	}

	// 6. IKEv2 SA proposal selection & RFC 7296 IKE_SA rekey derivation
	ikeProp := ikeProposalSpec{
		Num:     1,
		ProtoID: 1,
		Transforms: []ikeTransform{
			{Type: ikeTransformEncr, ID: ikeEncrAESGCM16, KeyBits: 256},
			{Type: ikeTransformPRF, ID: ikePRFHMACSHA256},
			{Type: ikeTransformDH, ID: ikeDHECP256},
		},
	}
	selSuite, ok := selectIKESuiteFromProposal(ikeProp)
	if !ok || selSuite.EncrID != ikeEncrAESGCM16 || selSuite.EncrKeyLen != 32 || selSuite.PRFID != ikePRFHMACSHA256 {
		t.Fatalf("unexpected selected IKE suite: ok=%v suite=%+v", ok, selSuite)
	}
	espProp := ikeProposalSpec{
		Num:     1,
		ProtoID: 3,
		SPI:     []byte{0x12, 0x34, 0x56, 0x78},
		Transforms: []ikeTransform{
			{Type: ikeTransformEncr, ID: ikeEncrAESCBC, KeyBits: 256},
			{Type: ikeTransformInteg, ID: ikeAuthHMACSHA256_128},
		},
	}
	eID, eLen, aID, spiOut, espOk := selectESPSuiteFromProposal(espProp)
	if !espOk || eID != ikeEncrAESCBC || eLen != 32 || aID != ikeAuthHMACSHA256_128 || spiOut != 0x12345678 {
		t.Fatalf("unexpected selected ESP suite: ok=%v enc=%d len=%d auth=%d spi=%x", espOk, eID, eLen, aID, spiOut)
	}
	oldKeys := &ikeSAKeys{
		Suite: selSuite,
		SKd:   bytes.Repeat([]byte{0x33}, 32),
	}
	rekeyed, rErr := deriveRekeyedIKESAKeys(oldKeys, selSuite, [8]byte{1}, [8]byte{2}, bytes.Repeat([]byte{0xaa}, 16), bytes.Repeat([]byte{0xbb}, 16), nil, true)
	if rErr != nil || len(rekeyed.SKd) != 32 || len(rekeyed.SKei) != 36 || len(rekeyed.SKer) != 36 {
		t.Fatalf("deriveRekeyedIKESAKeys failed: %v", rErr)
	}
}

func TestDnsTunnelHelpersAndSecondConnectStability(t *testing.T) {
	// 1. decodeDnsServerPubKey accepts both 64-hex (DNSTT/VayDNS) and 32-byte Base64/Base64URL (Soar/Unbar)
	sampleBytes := bytes.Repeat([]byte{0x4a}, 32)
	sampleHex := hex.EncodeToString(sampleBytes)
	sampleB64 := base64.StdEncoding.EncodeToString(sampleBytes)
	sampleB64Raw := base64.RawURLEncoding.EncodeToString(sampleBytes)

	if raw1, hex1, err := decodeDnsServerPubKey(sampleHex); err != nil || hex1 != sampleHex || !bytes.Equal(raw1, sampleBytes) {
		t.Fatalf("decodeDnsServerPubKey hex failed: err=%v hex=%q", err, hex1)
	}
	if raw2, hex2, err := decodeDnsServerPubKey(sampleB64); err != nil || hex2 != sampleHex || !bytes.Equal(raw2, sampleBytes) {
		t.Fatalf("decodeDnsServerPubKey b64 failed: err=%v hex=%q", err, hex2)
	}
	if raw3, hex3, err := decodeDnsServerPubKey(sampleB64Raw); err != nil || hex3 != sampleHex || !bytes.Equal(raw3, sampleBytes) {
		t.Fatalf("decodeDnsServerPubKey rawurl b64 failed: err=%v hex=%q", err, hex3)
	}
	if _, _, err := decodeDnsServerPubKey("not-a-valid-key"); err == nil {
		t.Fatalf("expected invalid public key to fail decoding")
	}

	// 2. expandDnsResolverSpecs expands CIDR ranges, strips SlipNet :auth suffixes, and normalizes Persian digits
	expanded := expandDnsResolverSpecs([]string{
		"178.22.122.100:53:0, ۱85.51.200.2",
		"192.0.2.0/30",
	})
	joinedExp := strings.Join(expanded, ",")
	if !strings.Contains(joinedExp, "178.22.122.100:53") ||
		!strings.Contains(joinedExp, "185.51.200.2:53") ||
		!strings.Contains(joinedExp, "192.0.2.1:53") ||
		!strings.Contains(joinedExp, "192.0.2.2:53") {
		t.Fatalf("unexpected expandDnsResolverSpecs output: %v", expanded)
	}

	// 3. resolveEffectiveDnsEngine & isDnsTunnelMode cover Soar/Unbar, VayDNS, DNSTT, SayeDNS/NoizDNS, and DoH
	if !isDnsTunnelMode("dns") || !isDnsTunnelMode("blackout-dns") || !isDnsTunnelMode("soar") || !isDnsTunnelMode("vaydns_ssh") || !isDnsTunnelMode("doh") {
		t.Fatalf("expected DNS tunnel modes to be recognized")
	}
	if isDnsTunnelMode("vless") || isDnsTunnelMode("psiphon") {
		t.Fatalf("non-DNS mode falsely classified as DNS tunnel")
	}
	if got := resolveEffectiveDnsEngine(ClientProfile{Mode: "unbar"}); got != "soar" {
		t.Fatalf("expected unbar -> soar, got %q", got)
	}
	if got := resolveEffectiveDnsEngine(ClientProfile{Mode: "dns", DnsEngine: "noizdns_ssh"}); got != "sayedns_ssh" {
		t.Fatalf("expected noizdns_ssh -> sayedns_ssh, got %q", got)
	}
	if got := resolveEffectiveDnsEngine(ClientProfile{Mode: "dns", DnsPubKey: sampleHex, DnsDnsttCompat: true}); got != "dnstt" {
		t.Fatalf("expected hex + dnstt compat -> dnstt, got %q", got)
	}
	if got := resolveEffectiveDnsEngine(ClientProfile{Mode: "dns", DnsPubKey: sampleHex, DnsDnsttCompat: false}); got != "vaydns" {
		t.Fatalf("expected hex -> vaydns, got %q", got)
	}

	// 4. Bundled Iranian + SlipNet/Unbar gzipped resolvers lists are embedded & populated cleanly
	bundled := parseBundledIranianResolvers(bundledIrResolversRaw)
	if len(bundled) < 2000 {
		t.Fatalf("expected >= 2000 bundled Iranian resolvers, got %d", len(bundled))
	}
	slipnetPool := parseBundledSlipnetGzipResolvers(bundledSlipnetResolversGz)
	if len(slipnetPool) < 50000 {
		t.Fatalf("expected >= 50000 bundled SlipNet/Unbar offline resolvers, got %d", len(slipnetPool))
	}
	for _, r := range slipnetPool[:500] {
		if strings.HasPrefix(r, "10.") || strings.HasPrefix(r, "192.168.") || strings.HasPrefix(r, "127.") {
			t.Fatalf("unexpected private/loopback IP in bundled SlipNet resolvers: %q", r)
		}
	}

	// 5. VayDNS RR type validator across all 9 supported types + PingDnsConfigJSON validation
	for _, rt := range []string{"TXT", "A", "AAAA", "MX", "CNAME", "SRV", "NS", "NULL", "CAA"} {
		if !ensureVaydnsRRTypeValid(rt) {
			t.Fatalf("expected VayDNS RR type %q to be valid", rt)
		}
	}
	if ensureVaydnsRRTypeValid("BOGUS_RR") {
		t.Fatalf("expected invalid RR type to return false")
	}
	pingEmpty := PingDnsConfigJSON(`{"mode":"dns","dns_engine":"vaydns"}`)
	if !strings.Contains(pingEmpty, `"ok":false`) {
		t.Fatalf("expected PingDnsConfigJSON with missing domain/key to return ok:false, got %s", pingEmpty)
	}

	// 6. Aether UDP candidates must reject MASQUE ports (:443/:8443) and chained "->" endpoint strings
	eng := &Engine{
		stopCh: make(chan struct{}),
		profile: ClientProfile{
			Endpoint: "162.159.198.183:443 -> warp",
			WarpFallbacks: []string{
				"162.159.199.186:443",
				"188.114.97.3:8443",
				"162.159.192.1:2408",
			},
		},
	}
	udpCands := eng.buildAetherUdpCandidates("162.159.199.161:443")
	for _, c := range udpCands {
		if strings.Contains(c, "->") || strings.HasSuffix(c, ":443") || strings.HasSuffix(c, ":8443") {
			t.Fatalf("unexpected MASQUE/chained entry in buildAetherUdpCandidates: %q", c)
		}
	}

	// 7. psiphonSocksBridge.racePsiphonDial aborts promptly on stopCh without waiting out the dial timeout
	brStopCh := make(chan struct{})
	br := &psiphonSocksBridge{stopCh: brStopCh}
	close(brStopCh)
	start := time.Now()
	_, _, dialErr := br.racePsiphonDial([]string{"192.0.2.1:443", "192.0.2.2:443"}, 8*time.Second)
	if dialErr == nil || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("expected racePsiphonDial to abort fast on closed stopCh (elapsed=%v err=%v)", time.Since(start), dialErr)
	}

	// 8. Engine.Stop() completes cleanly and fast without hanging second-connect sessions
	stopStart := time.Now()
	eng.running.Store(true)
	eng.Stop()
	if time.Since(stopStart) > 2*time.Second {
		t.Fatalf("Engine.Stop took too long: %v", time.Since(stopStart))
	}
}

func TestAmneziaWgSocksAndProxyMode(t *testing.T) {
	// 1. AmneziaWG header rewriting, range matching, and S1/S2 handshake padding round-trip
	awgCfg := &amneziaWgConfig{
		S1: 12,
		S2: 18,
		H1: parseAwgHeaderRange("100100-100200"),
		H2: parseAwgHeaderRange("200200"),
		H3: parseAwgHeaderRange("300300"),
		H4: parseAwgHeaderRange("400400"),
	}
	bind := newAmneziaWgBind(awgCfg)
	if err := bind.Close(); err != nil {
		t.Fatalf("amneziaWgBind initial Close failed: %v", err)
	}
	if _, epErr := bind.ParseEndpoint("37.202.244.134:51821"); epErr != nil {
		t.Fatalf("amneziaWgBind ParseEndpoint after Close must succeed (wireguard-go IpcSet/BindUpdate): %v", epErr)
	}
	if fns, _, oErr := bind.Open(0); oErr != nil || len(fns) == 0 {
		t.Fatalf("amneziaWgBind re-Open after Close failed: len=%d err=%v", len(fns), oErr)
	}
	_ = bind.Close()

	// Type 1 Handshake Init (148 bytes)
	pkt1 := make([]byte, 148)
	binary.LittleEndian.PutUint32(pkt1[:4], 1)
	pkt1[10] = 0xAB
	enc1 := bind.transformSendPacket(pkt1)
	if len(enc1) != 148+12 {
		t.Fatalf("expected S1=12 padded length 160, got %d", len(enc1))
	}
	h1Val := binary.LittleEndian.Uint32(enc1[12:16])
	if h1Val < 100100 || h1Val > 100200 {
		t.Fatalf("expected obfuscated H1 inside [100100,100200], got %d", h1Val)
	}
	dec1, changed1 := bind.transformRecvPacket(append([]byte(nil), enc1...))
	if !changed1 || len(dec1) != 148 || binary.LittleEndian.Uint32(dec1[:4]) != 1 || dec1[10] != 0xAB {
		t.Fatalf("AmneziaWG Type 1 decode round-trip failed: len=%d changed=%v", len(dec1), changed1)
	}

	// Type 4 Transport Data (64 bytes)
	pkt4 := make([]byte, 64)
	binary.LittleEndian.PutUint32(pkt4[:4], 4)
	pkt4[32] = 0xCD
	enc4 := bind.transformSendPacket(pkt4)
	if len(enc4) != 64 || binary.LittleEndian.Uint32(enc4[:4]) != 400400 {
		t.Fatalf("expected H4=400400 on transport packet, got len=%d hdr=%d", len(enc4), binary.LittleEndian.Uint32(enc4[:4]))
	}
	dec4, changed4 := bind.transformRecvPacket(append([]byte(nil), enc4...))
	if !changed4 || binary.LittleEndian.Uint32(dec4[:4]) != 4 || dec4[32] != 0xCD {
		t.Fatalf("AmneziaWG Type 4 decode round-trip failed")
	}

	// 2. AmneziaWG v1.5 CPS packet compiler
	cps := buildAwgCpsPacket("<b 0xdeadbeef><c><r 6>", 7)
	if len(cps) != 4+4+6 || cps[0] != 0xde || cps[3] != 0xef || binary.BigEndian.Uint32(cps[4:8]) != 7 {
		t.Fatalf("unexpected AWG CPS packet: %x", cps)
	}

	// 3. SOCKS outbound normalization strips empty users, enforces domainStrategy AsIs, omits UDP 1.1.1.1 DNS, injects custom HTTP+SOCKS auth
	rawSocksCfg, _ := json.Marshal(map[string]any{
		"outbounds": []any{
			map[string]any{
				"tag":      "proxy",
				"protocol": "socks",
				"settings": map[string]any{
					"servers": []any{
						map[string]any{
							"address": "203.0.113.10",
							"port":    1080,
							"users":   []any{map[string]any{"user": "", "pass": ""}},
						},
					},
				},
			},
		},
	})
	prepared := prepareXrayConfigForEngineWithProxyOptions(string(rawSocksCfg), "0.0.0.0", 20808, "0.0.0.0:20809", "ram", "secret", 20810, false, true)
	var pMap map[string]any
	if err := json.Unmarshal([]byte(prepared), &pMap); err != nil {
		t.Fatalf("failed to parse prepared SOCKS config: %v", err)
	}
	if routing, _ := pMap["routing"].(map[string]any); routing == nil || routing["domainStrategy"] != "AsIs" {
		t.Fatalf("expected domainStrategy AsIs for SOCKS outbound, got %v", routing)
	}
	if outbounds, _ := pMap["outbounds"].([]any); len(outbounds) > 0 {
		firstOb, _ := outbounds[0].(map[string]any)
		srvList, _ := firstOb["settings"].(map[string]any)["servers"].([]any)
		srv0, _ := srvList[0].(map[string]any)
		if _, hasUsers := srv0["users"]; hasUsers {
			t.Fatalf("expected empty SOCKS users to be stripped, got %v", srv0["users"])
		}
	}
	if inbounds, _ := pMap["inbounds"].([]any); len(inbounds) != 3 {
		t.Fatalf("expected 3 inbounds (socks-in, socks-tun-internal, http-in), got %d", len(inbounds))
	}

	// 4. Proxy-Only SOCKS5 RFC 1929 auth & HTTP 407 auth challenge verification
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks test failed: %v", err)
	}
	hLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ln.Close()
		t.Fatalf("listen http test failed: %v", err)
	}
	pEng := &Engine{
		stopCh: make(chan struct{}),
		profile: ClientProfile{
			ConnectionMode: "proxy",
			LocalSocksAddr: ln.Addr().String(),
			LocalHttpAddr:  hLn.Addr().String(),
			ProxyAuthUser:  "alice",
			ProxyAuthPass:  "pass123",
		},
		listener:     ln,
		httpListener: hLn,
	}
	pEng.running.Store(true)
	go pEng.serveSocksLoopOn(ln, true)
	go pEng.serveHttpProxyLoop(hLn)
	defer pEng.Stop()

	// Unauthenticated HTTP proxy request must return 407 Proxy Authentication Required
	hConn, err := net.DialTimeout("tcp", hLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial http proxy failed: %v", err)
	}
	_, _ = hConn.Write([]byte("CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n"))
	hRespBuf := make([]byte, 256)
	_ = hConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	hn, _ := hConn.Read(hRespBuf)
	_ = hConn.Close()
	if !strings.Contains(string(hRespBuf[:hn]), "407") {
		t.Fatalf("expected HTTP 407 challenge without Proxy-Authorization, got %q", string(hRespBuf[:hn]))
	}

	// Wrong SOCKS5 credentials must be rejected
	if _, dErr := dialViaSocks5WithAuth(ln.Addr().String(), "1.1.1.1:80", "alice", "wrongpass", 2*time.Second); dErr == nil {
		t.Fatalf("expected wrong SOCKS5 password to be rejected")
	}
}

func TestDnsScanProgressAndWireguardConfig(t *testing.T) {
	rawProg := GetDnsScanProgressJSON()
	var prog struct {
		Active       bool   `json:"active"`
		Stage        string `json:"stage"`
		Total        int64  `json:"total"`
		PoolCapacity int64  `json:"pool_capacity"`
	}
	if err := json.Unmarshal([]byte(rawProg), &prog); err != nil {
		t.Fatalf("GetDnsScanProgressJSON invalid json: %v", err)
	}
	if prog.Stage == "" {
		t.Fatalf("expected non-empty scan stage in GetDnsScanProgressJSON")
	}
	if prog.PoolCapacity < 5_000_000 {
		t.Fatalf("expected multi-million DNS pool capacity >= 5,000,000, got %d", prog.PoolCapacity)
	}

	// Verify multi-million CIDR pool capacity & strided stream covers subnets uniquely
	allCap := computeMultiMillionPoolCapacity(false)
	irCap := computeMultiMillionPoolCapacity(true)
	if allCap < 5_000_000 || irCap < 3_000_000 {
		t.Fatalf("expected >=5M total and >=3M IR DNS capacity, got all=%d ir=%d", allCap, irCap)
	}
	stream := newDnsResolverStream([]string{"178.22.122.100:53"}, buildDnsCidrBlocksForSource("all"))
	seenSample := make(map[string]struct{}, 64)
	for i := int64(0); i < 64; i++ {
		addr := stream.at(i)
		if addr == "" || !strings.HasSuffix(addr, ":53") {
			t.Fatalf("invalid streamed resolver at %d: %q", i, addr)
		}
		if _, dup := seenSample[addr]; dup {
			t.Fatalf("duplicate streamed resolver %q at index %d", addr, i)
		}
		seenSample[addr] = struct{}{}
	}
	StopDnsScan()

	sbWg := `{"outbounds":[{"type":"wireguard","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peer_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","server":"1.2.3.4","server_port":51820,"local_address":["10.0.0.2/32"],"mtu":1120}]}`
	cfg, err := buildAmneziaConfigFromProfile(ClientProfile{
		Mode:           "xray",
		XrayConfigJSON: sbWg,
	})
	if err != nil {
		t.Fatalf("expected sing-box wireguard profile to parse cleanly, got %v", err)
	}
	if cfg.MTU != 1120 || cfg.Endpoint != "1.2.3.4:51820" {
		t.Fatalf("unexpected wg config parsed: mtu=%d endpoint=%s", cfg.MTU, cfg.Endpoint)
	}
	if len(bundledIranianResolvers) < 200 {
		t.Fatalf("expected expanded bundledIranianResolvers >= 200, got %d", len(bundledIranianResolvers))
	}
}

func TestThermalIdleBackoffAndProxyViaWarpProfile(t *testing.T) {
	if d := tunPumpIdleSleep(0); d != 150*time.Microsecond {
		t.Fatalf("expected 150us backoff at idleSpins=0, got %v", d)
	}
	if d := tunPumpIdleSleep(10); d != 600*time.Microsecond {
		t.Fatalf("expected 600us backoff at idleSpins=10, got %v", d)
	}
	if d := tunPumpIdleSleep(40); d != 2*time.Millisecond {
		t.Fatalf("expected 2ms backoff at idleSpins=40, got %v", d)
	}
	if d := tunPumpIdleSleep(150); d != 6*time.Millisecond {
		t.Fatalf("expected 6ms thermal sleep at idleSpins=150, got %v", d)
	}

	raw := `{"mode":"vless","proxy_via_warp_in_warp":true,"warp_location_hint":"DE","ad_blocker":true}`
	var prof ClientProfile
	if err := json.Unmarshal([]byte(raw), &prof); err != nil {
		t.Fatalf("unmarshal ProxyViaWarpInWarp failed: %v", err)
	}
	if !prof.ProxyViaWarpInWarp || prof.WarpLocationHint != "DE" || prof.Mode != "vless" {
		t.Fatalf("unexpected ClientProfile fields: %+v", prof)
	}
	reEncoded, err := json.Marshal(prof)
	if err != nil || !strings.Contains(string(reEncoded), `"proxy_via_warp_in_warp":true`) {
		t.Fatalf("expected proxy_via_warp_in_warp in marshaled JSON, got %s (%v)", string(reEncoded), err)
	}
}

func TestIsValidPsiphonTunnelProtocolAndViaAetherPlan(t *testing.T) {
	validProtos := []string{"TLS-OSSH", "OSSH", "SSH", "FRONTED-MEEK-HTTP-OSSH", "QUIC-OSSH"}
	for _, vp := range validProtos {
		if !isValidPsiphonTunnelProtocol(vp) {
			t.Fatalf("expected valid Psiphon protocol %q to pass allowlist", vp)
		}
	}
	invalidProtos := []string{"", "INVALID_TOKEN", "AETHER-WARP", "TLS-OSSH;rm -rf", "HTTP"}
	for _, ip := range invalidProtos {
		if isValidPsiphonTunnelProtocol(ip) {
			t.Fatalf("expected invalid protocol token %q to be rejected", ip)
		}
	}

	// Bogus/corrupted saved protocol hints must NEVER pollute LimitTunnelProtocols
	limBad, initBad, _ := buildPsiphonProtocolPlanWithCdnStrictHint("auto", "auto", "", "NOT-A-REAL-PROTOCOL", true)
	for _, p := range limBad {
		if p == "NOT-A-REAL-PROTOCOL" {
			t.Fatalf("bogus hint leaked into limit plan: %v", limBad)
		}
	}
	for _, p := range initBad {
		if p == "NOT-A-REAL-PROTOCOL" {
			t.Fatalf("bogus hint leaked into initial plan: %v", initBad)
		}
	}

	// Valid soft hint promotes the protocol first without restricting LimitTunnelProtocols
	limSoft, initSoft, cntSoft := buildPsiphonProtocolPlanWithCdnStrictHint("auto", "auto", "", "TLS-OSSH", false)
	if len(limSoft) != 0 || len(initSoft) == 0 || initSoft[0] != "TLS-OSSH" || cntSoft == 0 {
		t.Fatalf("expected soft hint to promote TLS-OSSH first with empty limit, got lim=%v init=%v cnt=%d", limSoft, initSoft, cntSoft)
	}
}

func TestRankAetherMasqueSnisLowestPingFirst(t *testing.T) {
	cands, isCustom := resolveAetherMasqueSniCandidates("", "www.cloudflare.com")
	if isCustom || len(cands) < 3 {
		t.Fatalf("expected default multi-candidate SNI list, got custom=%v cands=%v", isCustom, cands)
	}

	latencies := map[string]struct {
		rtt time.Duration
		ok  bool
	}{
		cands[0]: {rtt: 185 * time.Millisecond, ok: true},
		cands[1]: {rtt: 0, ok: false},
		cands[2]: {rtt: 28 * time.Millisecond, ok: true},
	}

	ranked := rankAetherMasqueSnisByPing(context.Background(), cands[:3], func(_ context.Context, sni string) (time.Duration, bool) {
		res, exists := latencies[sni]
		if !exists {
			return 0, false
		}
		return res.rtt, res.ok
	})

	if len(ranked) != 3 {
		t.Fatalf("expected 3 ranked SNIs, got %v", ranked)
	}
	if ranked[0] != cands[2] {
		t.Fatalf("expected lowest-ping SNI %q (28ms) ranked first, got %v", cands[2], ranked)
	}
	if ranked[1] != cands[0] {
		t.Fatalf("expected slower working SNI %q (185ms) ranked second, got %v", cands[0], ranked)
	}
	if ranked[2] != cands[1] {
		t.Fatalf("expected failed SNI %q ranked last, got %v", cands[1], ranked)
	}

	// Verify >1000-SNI wave probing when deepSni=true discovers fast SNIs past index 10
	deepCands, _ := resolveAetherMasqueSniCandidatesWithDeep("", "www.cloudflare.com", true)
	if len(deepCands) < 1000 {
		t.Fatalf("expected >= 1000 SNI candidates when deepSni=true, got %d", len(deepCands))
	}
	largeLatencies := map[string]struct {
		rtt time.Duration
		ok  bool
	}{
		deepCands[35]: {rtt: 74 * time.Millisecond, ok: true},
		deepCands[15]: {rtt: 19 * time.Millisecond, ok: true},
	}
	rankedLarge := rankAetherMasqueSnisByPing(context.Background(), deepCands, func(_ context.Context, sni string) (time.Duration, bool) {
		res, exists := largeLatencies[sni]
		if !exists {
			return 0, false
		}
		return res.rtt, res.ok
	})
	if len(rankedLarge) != len(deepCands) {
		t.Fatalf("expected %d ranked SNIs, got %d", len(deepCands), len(rankedLarge))
	}
	if rankedLarge[0] != deepCands[15] || rankedLarge[1] != deepCands[35] {
		t.Fatalf("expected fast SNIs past index 10 (%q, %q) ranked first, got %v", deepCands[15], deepCands[35], rankedLarge[:4])
	}
}

func TestPsiphonSessionCacheCleanup(t *testing.T) {
	tmpDir := t.TempDir()
	staleFiles := []string{
		"ramer_psiphon_last_good.json",
		"ramer_psiphon_last_good.json.tmp",
		"psiphon.boltdb",
		"psiphon.boltdb.lock",
		"psiphon.boltdb.tmp",
		"remote_server_list",
		"remote_server_list.etag",
		"server_list_compressed",
	}
	for _, f := range staleFiles {
		if err := os.WriteFile(filepath.Join(tmpDir, f), []byte("stale"), 0o600); err != nil {
			t.Fatalf("write stale file %s: %v", f, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "datastore"), 0o700); err != nil {
		t.Fatalf("mkdir datastore: %v", err)
	}

	// Unrelated marker outside cacheEntries should survive if added in test
	if err := os.WriteFile(filepath.Join(tmpDir, "custom_note.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatalf("write note: %v", err)
	}

	clearPsiphonSessionCache(tmpDir)
	if _, err := os.Stat(filepath.Join(tmpDir, "ramer_psiphon_last_good.json")); !os.IsNotExist(err) {
		t.Fatalf("expected clearPsiphonSessionCache to remove last-good cache")
	}

	prepareFreshPsiphonDataDir(tmpDir)
	for _, f := range staleFiles {
		if _, err := os.Stat(filepath.Join(tmpDir, f)); !os.IsNotExist(err) {
			t.Fatalf("expected prepareFreshPsiphonDataDir to remove %s", f)
		}
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "datastore")); !os.IsNotExist(err) {
		t.Fatalf("expected prepareFreshPsiphonDataDir to remove datastore dir")
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "custom_note.txt")); err != nil {
		t.Fatalf("expected unrelated files to stay intact: %v", err)
	}

	sess1 := prepareFreshPsiphonSessionDir(tmpDir, true)
	sess2 := prepareFreshPsiphonSessionDir(tmpDir, true)
	if sess1 == "" || sess2 == "" || sess1 == sess2 {
		t.Fatalf("expected distinct isolated session dirs, got sess1=%q sess2=%q", sess1, sess2)
	}
	if _, err := os.Stat(sess1); !os.IsNotExist(err) {
		t.Fatalf("expected old session dir %q to be pruned before new session", sess1)
	}
	if info, err := os.Stat(sess2); err != nil || !info.IsDir() {
		t.Fatalf("expected active session dir %q to exist: %v", sess2, err)
	}
}

func TestAetherDualStackScannerAndH2H3Winner(t *testing.T) {
	// 1. selectBetterMasqueLeg prefers higher verified payload throughput over marginally faster stale leg
	h2Leg := &mciSwarmLeg{id: "leg-h2", subProto: "h2"}
	h2Leg.lastSpeedBps.Store(24 * 1024)
	h2Leg.probeLatencyMs.Store(80)

	h3Leg := &mciSwarmLeg{id: "leg-h3", subProto: "h3"}
	h3Leg.lastSpeedBps.Store(320 * 1024)
	h3Leg.probeLatencyMs.Store(95)

	win, lose := selectBetterMasqueLeg(h2Leg, h3Leg)
	if win != h3Leg || lose != h2Leg {
		t.Fatalf("expected higher-throughput H3 leg to win, got win=%v lose=%v", win, lose)
	}

	// Tie within 15% resolves by lower verified RTT
	h3Tie := &mciSwarmLeg{id: "leg-h3-tie", subProto: "h3"}
	h3Tie.lastSpeedBps.Store(250 * 1024)
	h3Tie.probeLatencyMs.Store(140)
	h2Tie := &mciSwarmLeg{id: "leg-h2-tie", subProto: "h2"}
	h2Tie.lastSpeedBps.Store(240 * 1024)
	h2Tie.probeLatencyMs.Store(52)
	winTie, _ := selectBetterMasqueLeg(h3Tie, h2Tie)
	if winTie != h2Tie {
		t.Fatalf("expected lower-latency tiebreaker H2 leg to win, got %v", winTie)
	}

	// 2. Dual-stack IPv4/IPv6 scanner candidate sets honor ipMode cleanly
	mAll, wAll := buildWarpScanCandidateSets(false, "all")
	hasMasqueV4, hasMasqueV6 := false, false
	for _, ep := range mAll {
		if isIPv6MaskEndpoint(ep) {
			hasMasqueV6 = true
		} else {
			hasMasqueV4 = true
		}
	}
	if !hasMasqueV4 || !hasMasqueV6 || len(wAll) == 0 {
		t.Fatalf("expected 'all' mode to include both IPv4 (%v) and IPv6 (%v) MASQUE + WG (%d)", hasMasqueV4, hasMasqueV6, len(wAll))
	}

	mV4, wV4 := buildWarpScanCandidateSets(false, "ipv4")
	for _, ep := range append(append([]string(nil), mV4...), wV4...) {
		if isIPv6MaskEndpoint(ep) {
			t.Fatalf("expected 'ipv4' mode to exclude IPv6 endpoint %s", ep)
		}
	}

	mV6, wV6 := buildWarpScanCandidateSets(false, "ipv6")
	if len(mV6) == 0 || len(wV6) == 0 {
		t.Fatalf("expected 'ipv6' mode to include IPv6 MASQUE (%d) and WG (%d)", len(mV6), len(wV6))
	}
	for _, ep := range append(append([]string(nil), mV6...), wV6...) {
		if !isIPv6MaskEndpoint(ep) {
			t.Fatalf("expected 'ipv6' mode to exclude IPv4 endpoint %s", ep)
		}
	}
}

func TestPsiphonHttpProxyAndStrictAetherCustomSpec(t *testing.T) {
	// 1. Psiphon HTTP Proxy disabled
	enabled, urlStr, hp, errMsg := resolvePsiphonHttpProxyConfig(ClientProfile{
		PsiphonProxyEnabled: false,
		PsiphonProxyMode:    "custom",
		PsiphonProxyHost:    "127.0.0.1",
		PsiphonProxyPort:    10808,
	})
	if enabled || urlStr != "" || hp != "" || errMsg != "" {
		t.Fatalf("expected disabled proxy to return empty state, got enabled=%v url=%q err=%q", enabled, urlStr, errMsg)
	}

	// 2. Psiphon HTTP Proxy custom mode with auth + domain
	enabled, urlStr, hp, errMsg = resolvePsiphonHttpProxyConfig(ClientProfile{
		PsiphonProxyEnabled: true,
		PsiphonProxyMode:    "custom",
		PsiphonProxyHost:    "127.0.0.1",
		PsiphonProxyPort:    10808,
		PsiphonProxyAuth:    true,
		PsiphonProxyUser:    "alice",
		PsiphonProxyPass:    "secret!",
		PsiphonProxyDomain:  "CORP",
	})
	if !enabled || errMsg != "" || hp != "127.0.0.1:10808" || !strings.Contains(urlStr, "CORP%5Calice:secret%21@127.0.0.1:10808") {
		t.Fatalf("unexpected custom auth proxy result: enabled=%v url=%q hp=%q err=%q", enabled, urlStr, hp, errMsg)
	}

	// 3. Psiphon HTTP Proxy validation errors on missing host / missing auth user
	_, _, _, errMissingHost := resolvePsiphonHttpProxyConfig(ClientProfile{
		PsiphonProxyEnabled: true,
		PsiphonProxyMode:    "custom",
		PsiphonProxyHost:    "",
		PsiphonProxyPort:    10808,
	})
	if errMissingHost == "" {
		t.Fatalf("expected validation error when custom proxy host is empty")
	}
	_, _, _, errMissingUser := resolvePsiphonHttpProxyConfig(ClientProfile{
		PsiphonProxyEnabled: true,
		PsiphonProxyMode:    "custom",
		PsiphonProxyHost:    "127.0.0.1",
		PsiphonProxyPort:    10808,
		PsiphonProxyAuth:    true,
		PsiphonProxyUser:    "",
	})
	if errMissingUser == "" {
		t.Fatalf("expected validation error when proxy auth is enabled with empty username")
	}

	// 4. Psiphon HTTP Proxy system mode reads HTTP_PROXY env fallback cleanly
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8118")
	enabled, urlStr, hp, errMsg = resolvePsiphonHttpProxyConfig(ClientProfile{
		PsiphonProxyEnabled: true,
		PsiphonProxyMode:    "system",
	})
	if !enabled || errMsg != "" || hp != "127.0.0.1:8118" || urlStr != "http://127.0.0.1:8118" {
		t.Fatalf("expected system env proxy fallback 127.0.0.1:8118, got enabled=%v url=%q hp=%q err=%q", enabled, urlStr, hp, errMsg)
	}

	// 5. Aether Strict Custom Spec: IP + Port isolates exclusively to that single endpoint
	strictBoth := &Engine{
		stopCh: make(chan struct{}),
		profile: ClientProfile{
			AetherCustomEnabled: true,
			Endpoint:            "162.159.198.42:8443",
			MasqueSni:           "chatgpt.com",
		},
	}
	mStrictBoth := strictBoth.buildAetherMaskDialList(&mciMasqueIdentity{endpoints: []string{"162.159.199.186:443"}}, "188.114.97.3:443")
	if len(mStrictBoth) != 1 || mStrictBoth[0] != "162.159.198.42:8443" {
		t.Fatalf("expected strict IP+Port MASQUE list [162.159.198.42:8443], got %v", mStrictBoth)
	}
	wStrictBoth := strictBoth.buildAetherUdpCandidates("162.159.192.1:2408")
	if len(wStrictBoth) != 1 || wStrictBoth[0] != "162.159.198.42:8443" {
		t.Fatalf("expected strict IP+Port UDP list [162.159.198.42:8443], got %v", wStrictBoth)
	}

	// 6. Aether Strict Custom Spec: IP only leaves Port automatic for that exact IP
	strictIpOnly := &Engine{
		stopCh: make(chan struct{}),
		profile: ClientProfile{
			AetherCustomEnabled: true,
			Endpoint:            "162.159.195.10",
		},
	}
	mStrictIp := strictIpOnly.buildAetherMaskDialList(&mciMasqueIdentity{endpoints: []string{"162.159.199.186:443"}}, "")
	if len(mStrictIp) != 2 || mStrictIp[0] != "162.159.195.10:443" || mStrictIp[1] != "162.159.195.10:8443" {
		t.Fatalf("expected strict IP-only MASQUE ports [443,8443] for 162.159.195.10, got %v", mStrictIp)
	}

	// 7. Aether Strict Custom Spec: Port only leaves IP automatic while rewriting every endpoint port
	strictPortOnly := &Engine{
		stopCh: make(chan struct{}),
		profile: ClientProfile{
			AetherCustomEnabled: true,
			Endpoint:            ":8443",
		},
	}
	mStrictPort := strictPortOnly.buildAetherMaskDialList(&mciMasqueIdentity{endpoints: []string{"162.159.199.186:443"}}, "")
	if len(mStrictPort) == 0 {
		t.Fatalf("expected strict Port-only MASQUE candidates")
	}
	for _, ep := range mStrictPort {
		if !strings.HasSuffix(ep, ":8443") {
			t.Fatalf("expected every port-only MASQUE candidate to use :8443, got %s", ep)
		}
	}
}

func TestAetherV250Helpers(t *testing.T) {
	if got := normalizeAetherH3Opener(""); got != "auto" {
		t.Fatalf("expected empty opener to default to auto, got %q", got)
	}
	if got := normalizeAetherH3Opener("STUN"); got != "stun" {
		t.Fatalf("expected STUN opener, got %q", got)
	}
	if got := normalizeAetherH3Opener("quicv2"); got != "quic-v2" {
		t.Fatalf("expected quic-v2 opener, got %q", got)
	}
	if got := normalizeAetherH3Opener("off"); got != "off" {
		t.Fatalf("expected off opener, got %q", got)
	}

	if got := normalizeAetherNat64Country("uk"); got != "GB" {
		t.Fatalf("expected uk to normalize to GB, got %q", got)
	}
	if got := normalizeAetherNat64Country("invalid"); got != "off" {
		t.Fatalf("expected invalid nat64 country to normalize to off, got %q", got)
	}
	if got := normalizeAetherHandshakeVia("off"); got != "" {
		t.Fatalf("expected off handshake-via to normalize empty, got %q", got)
	}
	if got := normalizeAetherHandshakeVia(" 127.0.0.1:10808 "); got != "127.0.0.1:10808" {
		t.Fatalf("expected trimmed handshake-via proxy, got %q", got)
	}

	synthEp, cc, ok := synthesizeNat64Endpoint("162.159.192.1:2408", "NL")
	if !ok || cc != "NL" || !strings.Contains(synthEp, ":2408") || !strings.Contains(synthEp, "2a00:1098:2b::") {
		t.Fatalf("unexpected NL NAT64 endpoint: ep=%q cc=%q ok=%v", synthEp, cc, ok)
	}
	if _, _, offOk := synthesizeNat64Endpoint("162.159.192.1:2408", "off"); offOk {
		t.Fatalf("expected NAT64 off to return ok=false")
	}

	stun := buildAetherRfc8445StunBindingRequest()
	if len(stun) != 40 || stun[0] != 0x00 || stun[1] != 0x01 ||
		stun[4] != 0x21 || stun[5] != 0x12 || stun[6] != 0xa4 || stun[7] != 0x42 {
		t.Fatalf("unexpected RFC 8445 STUN Binding Request packet: len=%d head=%x", len(stun), stun[:8])
	}

	// Verify 8-slot MRU cache separates h2 and h3 cleanly
	recordMasqueWorkingGateway("h2", "162.159.198.1:443")
	recordMasqueWorkingGateway("h3", "188.114.97.3:443")
	h2Only := getRememberedMasqueGateways(true, false)
	h3Only := getRememberedMasqueGateways(false, true)
	if len(h2Only) == 0 || h2Only[0] != "162.159.198.1:443" {
		t.Fatalf("expected remembered h2 gateway at head, got %v", h2Only)
	}
	if len(h3Only) == 0 || h3Only[0] != "188.114.97.3:443" {
		t.Fatalf("expected remembered h3 gateway at head, got %v", h3Only)
	}

	// Multi-SNI comma list preserved cleanly
	snis, isCustom := resolveAetherMasqueSniCandidatesWithDeep("chatgpt.com, discord.com, cloudflare.com", "", false)
	if !isCustom || len(snis) < 3 {
		t.Fatalf("expected >=3 multi-SNI candidates with custom=true, got custom=%v snis=%v", isCustom, snis)
	}
}

func TestCustomDnsAndAiUnlockHelpers(t *testing.T) {
	// 1. parseCustomDnsSpec extracts IPv4, IPv6, tcp/udp prefixes (case-insensitive), ports, and DoH URLs
	ips, dohs := parseCustomDnsSpec("1.1.1.1, TCP://8.8.8.8:53; UDP://9.9.9.9 https://dns.quad9.net/dns-query [2606:4700:4700::1111]:53 invalid_host")
	if len(ips) != 4 || ips[0] != "1.1.1.1" || ips[1] != "8.8.8.8" || ips[2] != "9.9.9.9" || ips[3] != "2606:4700:4700::1111" {
		t.Fatalf("unexpected parsed custom DNS IPs: %v", ips)
	}
	if len(dohs) != 1 || dohs[0] != "https://dns.quad9.net/dns-query" {
		t.Fatalf("unexpected parsed custom DoH URLs: %v", dohs)
	}

	// 2. isAiUnlockDomain matches major AI services and subdomains only
	for _, aiHost := range []string{"chatgpt.com", "api.openai.com", "claude.ai", "gemini.google.com", "aistudio.google.com", "perplexity.ai", "grok.com"} {
		if !isAiUnlockDomain(aiHost) {
			t.Fatalf("expected %q to be classified as an AI domain", aiHost)
		}
	}
	for _, otherHost := range []string{"google.com", "example.org", "notopenai.com", ""} {
		if isAiUnlockDomain(otherHost) {
			t.Fatalf("expected %q NOT to be classified as an AI domain", otherHost)
		}
	}

	// 3. prepareXrayConfigForEngineWithDnsOptions injects Custom DNS and AI Unlock (UseIPv4 + top-priority outbound rule)
	rawCfg := `{
		"inbounds": [{"tag":"socks-in","port":10808,"listen":"127.0.0.1","protocol":"socks"}],
		"outbounds": [
			{"tag":"proxy","protocol":"vless","settings":{}},
			{"tag":"direct","protocol":"freedom","settings":{}}
		]
	}`
	prepared := prepareXrayConfigForEngineWithDnsOptions(
		rawCfg,
		"127.0.0.1",
		10808,
		"",
		"",
		"",
		0,
		false,
		true,
		xrayDnsPolicy{
			CustomDnsEnabled: true,
			CustomDns:        "https://dns.adguard-dns.com/dns-query, 9.9.9.9",
			AiUnlockEnabled:  true,
			AiUnlockDns:      "178.22.122.100",
		},
	)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(prepared), &parsed); err != nil {
		t.Fatalf("prepared Xray config is invalid JSON: %v", err)
	}
	dnsMap, _ := parsed["dns"].(map[string]any)
	servers, _ := dnsMap["servers"].([]any)
	if len(servers) < 3 {
		t.Fatalf("expected AI + custom DNS servers injected into Xray dns.servers, got %v", servers)
	}
	firstSrv, _ := servers[0].(map[string]any)
	if firstSrv["address"] != "178.22.122.100" || firstSrv["queryStrategy"] != "UseIPv4" {
		t.Fatalf("expected first DNS entry to use custom AI Smart DNS with UseIPv4, got %v", firstSrv)
	}
	if servers[1] != "https://dns.adguard-dns.com/dns-query" || servers[2] != "9.9.9.9" {
		t.Fatalf("expected custom DoH/IP prepended after AI entry, got %v", servers)
	}
	routingMap, _ := parsed["routing"].(map[string]any)
	rules, _ := routingMap["rules"].([]any)
	if len(rules) == 0 {
		t.Fatalf("expected routing rules injected for AI Unlock")
	}
	topRule, _ := rules[0].(map[string]any)
	if topRule["outboundTag"] != "proxy" {
		t.Fatalf("expected AI Unlock routing rule at top pointing to proxy outbound, got %v", topRule)
	}
}

func TestTorExitCountryControlParsers(t *testing.T) {
	if !isValidIsoCountry("dk") || !isValidIsoCountry("DE") || isValidIsoCountry("??") || isValidIsoCountry("A1") || isValidIsoCountry("AUTO") {
		t.Fatalf("unexpected isValidIsoCountry result")
	}
	circStatus := "250+circuit-status=\n" +
		"12 BUILT $AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA~g1,$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB~m1,$CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC~hs1 PURPOSE=HS_CLIENT_REND\n" +
		"15 BUILT $1111111111111111111111111111111111111111~guard,$2222222222222222222222222222222222222222~mid,$3333333333333333333333333333333333333333~dkexit BUILD_FLAGS=NEED_CAPACITY PURPOSE=GENERAL\n" +
		".\n250 OK\n"
	fp := extractTorExitFingerprintFromCircuitStatus(circStatus)
	if fp != "3333333333333333333333333333333333333333" {
		t.Fatalf("expected GENERAL circuit exit fingerprint, got %q", fp)
	}
	nsResp := "250+ns/id/3333333333333333333333333333333333333333=\n" +
		"r dkexit AAA BBB 2026-12-20 15:00:00 185.220.101.42 443 0\n" +
		"s Exit Fast Guard Running Stable Valid\n"
	ip := extractTorRouterIPv4FromNs(nsResp)
	if ip != "185.220.101.42" {
		t.Fatalf("expected IPv4 185.220.101.42, got %q", ip)
	}
	if cc := parseTorIpToCountry("250-ip-to-country/185.220.101.42=dk"); cc != "DK" {
		t.Fatalf("expected DK, got %q", cc)
	}
	if cc := parseTorIpToCountry("250-ip-to-country/185.220.101.42=??"); cc != "" {
		t.Fatalf("expected empty for ??, got %q", cc)
	}
}

func TestFirefoxH2ConnectHelpers(t *testing.T) {
	sampleJWT := "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjE5MDAwMDAwMDB9.abcdefghijk12345"

	// 1. Token sanitizer strips repeated Bearer prefixes, quotes, and outer whitespace
	if got := sanitizeFirefoxBearerToken(`  "Bearer Bearer ` + sampleJWT + `"  `); got != sampleJWT {
		t.Fatalf("expected sanitized JWT %q, got %q", sampleJWT, got)
	}
	if got := sanitizeFirefoxBearerToken("bad token\nvalue"); got != "" {
		t.Fatalf("expected empty for token with whitespace/newline, got %q", got)
	}

	// 2. H2 CONNECT request matches x/net/http2 RoundTrip proxy semantics
	reqStd, err := buildFirefoxH2ConnectRequest(
		context.Background(),
		"p.m1.fastly-masque.net:2499",
		"cloudflare-dns.com:443",
		"Bearer "+sampleJWT,
		io.NopCloser(strings.NewReader("")),
	)
	if err != nil {
		t.Fatalf("buildFirefoxH2ConnectRequest failed: %v", err)
	}
	if reqStd.Method != http.MethodConnect || reqStd.Host != "cloudflare-dns.com:443" ||
		reqStd.URL.Scheme != "http" || reqStd.URL.Host != "p.m1.fastly-masque.net:2499" {
		t.Fatalf("unexpected H2 CONNECT request: method=%q host=%q url=%+v cl=%d", reqStd.Method, reqStd.Host, reqStd.URL, reqStd.ContentLength)
	}
	if got := reqStd.Header.Get("Proxy-Authorization"); got != "Bearer "+sampleJWT {
		t.Fatalf("unexpected Proxy-Authorization header: %q", got)
	}
	if got := reqStd.Header.Get("User-Agent"); !strings.Contains(got, "Firefox/158.0") {
		t.Fatalf("expected Firefox/158.0 User-Agent, got %q", got)
	}

	// 3. Diagnostic formatter preserves status/Proxy-Status/Server while redacting secrets
	hdr := make(http.Header)
	hdr.Set("Proxy-Status", "fastly; error=http_request_error")
	hdr.Set("Server", "fastly")
	resp := &http.Response{
		StatusCode: http.StatusBadRequest,
		Header:     hdr,
		Body:       io.NopCloser(strings.NewReader("invalid header Bearer " + sampleJWT + " token=supersecret123")),
	}
	diagErr := formatFirefoxConnectError("h2", resp)
	if !isFirefoxConnectStatus(diagErr, http.StatusBadRequest) {
		t.Fatalf("expected isFirefoxConnectStatus 400=true, got err=%v", diagErr)
	}
	msg := diagErr.Error()
	if !strings.Contains(msg, "status 400") || !strings.Contains(msg, "proxy-status=fastly") || !strings.Contains(msg, "server=fastly") {
		t.Fatalf("expected diagnostic metadata in error message, got %q", msg)
	}
	if strings.Contains(msg, sampleJWT) || strings.Contains(msg, "supersecret123") {
		t.Fatalf("diagnostic error leaked secret material: %q", msg)
	}
	if short := summarizeFirefoxErrShort(diagErr); short != "HTTP 400" {
		t.Fatalf("expected short summary HTTP 400, got %q", short)
	}

	// 4. Desktop Firefox 158 uTLS ClientHello spec
	spec := buildFirefoxClientHelloSpec("h2", "http/1.1")
	if spec == nil || len(spec.CipherSuites) < 10 || len(spec.Extensions) < 15 {
		t.Fatalf("unexpected Firefox ClientHello spec: %+v", spec)
	}

	// 5. ClientHello splitting (SNI offset & two-record framing)
	sniName := []byte("p.m1.fastly-masque.net")
	sniExtBody := make([]byte, 0, 5+len(sniName))
	sniExtBody = append(sniExtBody, 0x00, byte(3+len(sniName)), 0x00, 0x00, byte(len(sniName)))
	sniExtBody = append(sniExtBody, sniName...)
	sniExt := make([]byte, 4+len(sniExtBody))
	binary.BigEndian.PutUint16(sniExt[0:], 0)
	binary.BigEndian.PutUint16(sniExt[2:], uint16(len(sniExtBody)))
	copy(sniExt[4:], sniExtBody)
	helloPayload := make([]byte, 0, 128)
	helloPayload = append(helloPayload, 0x03, 0x03)              // legacy_version
	helloPayload = append(helloPayload, make([]byte, 32)...)     // random
	helloPayload = append(helloPayload, 0x00)                    // session_id len
	helloPayload = append(helloPayload, 0x00, 0x02, 0x13, 0x01)  // cipher_suites
	helloPayload = append(helloPayload, 0x01, 0x00)              // compression_methods
	helloPayload = append(helloPayload, byte(len(sniExt)>>8), byte(len(sniExt)))
	helloPayload = append(helloPayload, sniExt...)
	rec := make([]byte, 5+4+len(helloPayload))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:], uint16(4+len(helloPayload)))
	rec[5] = 0x01
	rec[6] = byte(len(helloPayload) >> 16)
	rec[7] = byte(len(helloPayload) >> 8)
	rec[8] = byte(len(helloPayload))
	copy(rec[9:], helloPayload)
	off, offErr := findFirefoxHelloSNIOffset(rec)
	if offErr != nil || string(rec[off:off+len(sniName)]) != string(sniName) {
		t.Fatalf("unexpected SNI offset %d err=%v", off, offErr)
	}
	twoRecs, recErr := splitFirefoxHelloRecords(rec)
	if recErr != nil || len(twoRecs) != len(rec)+5 {
		t.Fatalf("expected two-record split length %d, got %d err=%v", len(rec)+5, len(twoRecs), recErr)
	}

	// 6. Remote Settings version comparison & JEXL filter evaluation
	if compareFirefoxToolkitVersions("160.0", "160.0a1") <= 0 {
		t.Fatalf("expected 160.0 > 160.0a1")
	}
	if ok, fErr := evaluateFirefoxServerFilter(`env.version | versionCompare("158.0") >= 0`, "160.0a1", "us"); fErr != nil || !ok {
		t.Fatalf("expected version filter match, got ok=%v err=%v", ok, fErr)
	}
	if _, fErr := evaluateFirefoxServerFilter(`env.foo == "bar" || env.baz == "1"`, "160.0a1", "us"); fErr == nil {
		t.Fatalf("expected unsupported filter expression to fail closed")
	}

	// 7. Proxy quota header parsing, JWT claim skew anchoring & allowed ports
	qHdr := make(http.Header)
	qHdr.Set("X-Quota-Unlimited", "false")
	qHdr.Set("X-Quota-Limit", "5000")
	qHdr.Set("X-Quota-Remaining", "250")
	qHdr.Set("X-Quota-Reset", "2030-01-01T00:00:00Z")
	usage, ok := parseFirefoxProxyUsage(qHdr)
	if !ok || usage.Unlimited || usage.Limit != 5000 || usage.Remaining != 250 || usage.Reset.IsZero() {
		t.Fatalf("unexpected parsed quota usage: ok=%v usage=%+v", ok, usage)
	}
	now := time.Unix(1700000000, 0)
	if offDur, aErr := anchorFirefoxJWTClaims(now.Unix()-600, 0, now.Unix()+300, now); aErr != nil || offDur != 600*time.Second {
		t.Fatalf("expected 600s clock skew offset, got %v err=%v", offDur, aErr)
	}
	if !isFirefoxAllowedDestinationPort("443") || !isFirefoxAllowedDestinationPort("80") || isFirefoxAllowedDestinationPort("53") {
		t.Fatalf("unexpected allowed destination port check")
	}
}

func makeTestJWT(t *testing.T, header map[string]any, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal jwt header: %v", err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal jwt claims: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(cb) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("test-signature-bytes"))
}

func TestFirefoxAuthAndHTTP400Handling(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	validHdr := map[string]any{"alg": "RS256", "typ": "JWT"}
	validPassJWT := makeTestJWT(t, validHdr, map[string]any{
		"sub": "user-123",
		"iss": "https://vpn.mozilla.org",
		"aud": []string{"proxy.fastly-masque.net"},
		"iat": now.Unix() - 5,
		"exp": now.Unix() + 600,
	})
	oauthShapedJWT := makeTestJWT(t, validHdr, map[string]any{
		"sub":       "user-123",
		"client_id": firefoxOAuthClientID,
		"scope":     firefoxOAuthScope,
		"iat":       now.Unix() - 5,
		"exp":       now.Unix() + 600,
	})
	missingExpJWT := makeTestJWT(t, validHdr, map[string]any{
		"sub": "user-123",
		"iat": now.Unix() - 5,
	})
	expiredJWT := makeTestJWT(t, validHdr, map[string]any{
		"sub": "user-123",
		"iat": now.Unix() - 600,
		"exp": now.Unix() - 60,
	})
	expiredNoStartJWT := makeTestJWT(t, validHdr, map[string]any{
		"sub": "user-123",
		"exp": now.Unix() - 60,
	})
	invertedJWT := makeTestJWT(t, validHdr, map[string]any{
		"sub": "user-123",
		"iat": now.Unix() + 60,
		"exp": now.Unix() + 30,
	})
	noneAlgJWT := makeTestJWT(t, map[string]any{"alg": "none"}, map[string]any{
		"sub": "user-123",
		"exp": now.Unix() + 600,
	})

	// 1. Strict ProxyPass JWT claim validation
	if exp, err := validateFirefoxProxyPassJWTAt(validPassJWT, now, now, true); err != nil || !exp.After(now) {
		t.Fatalf("expected valid ProxyPass JWT accepted, got exp=%v err=%v", exp, err)
	}
	if _, err := validateFirefoxProxyPassJWTAt(oauthShapedJWT, now, now, true); err == nil {
		t.Fatalf("expected OAuth-shaped JWT rejected as direct ProxyPass JWT")
	}
	if _, err := validateFirefoxProxyPassJWTAt(missingExpJWT, now, now, false); err == nil {
		t.Fatalf("expected JWT without exp claim rejected")
	}
	if _, err := validateFirefoxProxyPassJWTAt(expiredJWT, now, now, true); err == nil {
		t.Fatalf("expected expired direct ProxyPass JWT rejected without clock-skew re-anchoring")
	}
	if _, err := validateFirefoxProxyPassJWTAt(expiredNoStartJWT, now, now, false); err == nil {
		t.Fatalf("expected expired JWT without start claim rejected")
	}
	// Fresh Guardian response with >1m device clock skew IS re-anchored to its claimed lifetime (540s).
	if anchoredExp, err := validateFirefoxProxyPassJWTAt(expiredJWT, now, now, false); err != nil || anchoredExp.Sub(now) != 540*time.Second {
		t.Fatalf("expected fresh Guardian JWT re-anchored by +600s leaving 540s lifetime, got exp=%v err=%v", anchoredExp, err)
	}
	if _, err := validateFirefoxProxyPassJWTAt(invertedJWT, now, now, false); err == nil {
		t.Fatalf("expected JWT with exp <= iat rejected")
	}
	if _, err := validateFirefoxProxyPassJWTAt(noneAlgJWT, now, now, false); err == nil {
		t.Fatalf("expected JWT with alg=none rejected")
	}

	// 2. JWT-shaped OAuth access token in s.accessTokens MUST hit Guardian /api/v1/fpn/token
	//    and MUST NEVER be sent straight to Fastly.
	var mu sync.Mutex
	var calls []string
	tokenAttempts := 0
	guardianSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		attempt := tokenAttempts
		if r.URL.Path == "/api/v1/fpn/token" {
			tokenAttempts++
		}
		mu.Unlock()
		if gotAuth := r.Header.Get("Authorization"); gotAuth != "Bearer "+oauthShapedJWT {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/fpn/token":
			if attempt == 0 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"token": validPassJWT})
		case "/api/v1/fpn/activate":
			b, _ := io.ReadAll(r.Body)
			if len(b) != 0 {
				t.Errorf("expected empty activate body, got %d bytes", len(b))
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"subscribed":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer guardianSrv.Close()

	sess := &firefoxSession{
		accessTokens:        []string{oauthShapedJWT},
		directProxyPassJWTs: []string{expiredJWT},
		guardianBaseURL:     guardianSrv.URL,
		httpClientOverride:  guardianSrv.Client(),
		stopCh:              make(chan struct{}),
	}
	gotJWT, err := sess.acquireValidJWT(context.Background())
	if err != nil {
		t.Fatalf("acquireValidJWT failed: %v", err)
	}
	if gotJWT != validPassJWT {
		t.Fatalf("expected Guardian-issued ProxyPass JWT, never the raw OAuth access token")
	}
	if sess.currentJWTSource() != "guardian" {
		t.Fatalf("expected jwtSource=guardian, got %q", sess.currentJWTSource())
	}
	mu.Lock()
	gotCalls := append([]string(nil), calls...)
	mu.Unlock()
	if len(gotCalls) != 3 || gotCalls[0] != "GET /api/v1/fpn/token" || gotCalls[1] != "POST /api/v1/fpn/activate" || gotCalls[2] != "GET /api/v1/fpn/token" {
		t.Fatalf("unexpected Guardian call sequence: %v", gotCalls)
	}

	// 3. Guardian returning a JWT without exp MUST fail (never fabricate 15m expiry)
	badGuardian := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"token": missingExpJWT})
	}))
	defer badGuardian.Close()
	badSess := &firefoxSession{
		accessTokens:       []string{"opaque-token"},
		guardianBaseURL:    badGuardian.URL,
		httpClientOverride: badGuardian.Client(),
		stopCh:             make(chan struct{}),
	}
	if _, _, _, _, _, pErr := badSess.fetchProxyPassOnce(context.Background(), "opaque-token"); pErr == nil {
		t.Fatalf("expected fetchProxyPassOnce to reject Guardian JWT without exp claim")
	}

	// 4. Direct ProxyPass JWT fallback works only when valid and skipDirectCache=false
	directSess := &firefoxSession{
		directProxyPassJWTs: []string{validPassJWT},
		stopCh:              make(chan struct{}),
	}
	if dj, djErr := directSess.acquireValidJWT(context.Background()); djErr != nil || dj != validPassJWT || directSess.currentJWTSource() != "direct-jwt" {
		t.Fatalf("expected valid direct ProxyPass JWT accepted, got err=%v src=%q", djErr, directSess.currentJWTSource())
	}
	if _, fErr := directSess.acquireFreshProxyPassJWT(context.Background()); fErr == nil {
		t.Fatalf("expected acquireFreshProxyPassJWT to skip cached direct ProxyPass JWT")
	}

	// 5. H1 CONNECT exact header format & HTTP 400 must NOT retry on a fresh TCP+TLS connection
	clientConn, serverConn := net.Pipe()
	reqBuf := make(chan string, 1)
	go func() {
		defer serverConn.Close()
		buf := make([]byte, 4096)
		n, _ := serverConn.Read(buf)
		reqBuf <- string(buf[:n])
		_, _ = io.WriteString(serverConn,
			"HTTP/1.1 400 Bad Request\r\n"+
				"Proxy-Status: fastly; error=http_request_denied\r\n"+
				"Server: Fastly\r\n"+
				"Content-Type: text/plain\r\n"+
				"Content-Length: 52\r\n\r\n"+
				"bad request Bearer supersecret123 "+validPassJWT[:20])
	}()

	dialCalls := 0
	h1Sess := &firefoxSession{
		proxyAddr: "muc139.m1.fastly-masque.net:2499",
		proxyHost: "muc139.m1.fastly-masque.net",
		dialAddr:  "muc139.m1.fastly-masque.net:2499",
		h1Pool:    []firefoxH1PoolEntry{{conn: clientConn, createdAt: time.Now()}},
		dialUpstream: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalls++
			return nil, io.EOF
		},
		stopCh: make(chan struct{}),
	}
	_, h1Err := h1Sess.dialH1Connect(context.Background(), "cloudflare-dns.com:443", validPassJWT)
	rawReq := <-reqBuf
	expectedPrefix := "CONNECT cloudflare-dns.com:443 HTTP/1.1\r\n" +
		"Host: cloudflare-dns.com:443\r\n" +
		"Proxy-Authorization: Bearer " + validPassJWT + "\r\n" +
		"User-Agent: " + firefoxDefaultUserAgent + "\r\n\r\n"
	if rawReq != expectedPrefix {
		t.Fatalf("unexpected H1 CONNECT request:\ngot:  %q\nwant: %q", rawReq, expectedPrefix)
	}
	if !isFirefoxConnectStatus(h1Err, http.StatusBadRequest) || !isFirefoxConnectAnyStatus(h1Err) {
		t.Fatalf("expected firefoxConnectStatusError(400), got %v", h1Err)
	}
	if dialCalls != 0 {
		t.Fatalf("expected dialH1Connect NOT to open a fresh connection after HTTP 400, got dialCalls=%d", dialCalls)
	}
	errTxt := h1Err.Error()
	if !strings.Contains(errTxt, "proxy-status=fastly") || !strings.Contains(errTxt, "server=Fastly") {
		t.Fatalf("expected Fastly diagnostic headers preserved, got %q", errTxt)
	}
	if strings.Contains(errTxt, "supersecret123") || strings.Contains(errTxt, validPassJWT) {
		t.Fatalf("expected secret redacted from diagnostic error, got %q", errTxt)
	}

	// 6. Stale pooled H1 socket closing before HTTP response STILL retries on a fresh connection
	staleClient, staleServer := net.Pipe()
	_ = staleServer.Close()
	retryDialCalls := 0
	h1RetrySess := &firefoxSession{
		proxyAddr: "muc139.m1.fastly-masque.net:2499",
		proxyHost: "muc139.m1.fastly-masque.net",
		dialAddr:  "muc139.m1.fastly-masque.net:2499",
		h1Pool:    []firefoxH1PoolEntry{{conn: staleClient, createdAt: time.Now()}},
		dialUpstream: func(ctx context.Context, network, addr string) (net.Conn, error) {
			retryDialCalls++
			return nil, io.EOF
		},
		stopCh: make(chan struct{}),
	}
	_, _ = h1RetrySess.dialH1Connect(context.Background(), "cloudflare-dns.com:443", validPassJWT)
	if retryDialCalls == 0 {
		t.Fatalf("expected dialH1Connect to retry on fresh connection when pooled socket closed with no HTTP answer")
	}
}

func TestAetherFastConnectProfile(t *testing.T) {
	var defProf ClientProfile
	if err := json.Unmarshal([]byte(`{"mode":"aether"}`), &defProf); err != nil {
		t.Fatalf("unmarshal default profile: %v", err)
	}
	if defProf.AetherFastConnect {
		t.Fatalf("expected AetherFastConnect default false")
	}
	eDef := &Engine{profile: defProf}
	if eDef.isAetherFastConnect() {
		t.Fatalf("expected isAetherFastConnect() false by default")
	}

	var fastProf ClientProfile
	if err := json.Unmarshal([]byte(`{"mode":"aether","aether_fast_connect":true}`), &fastProf); err != nil {
		t.Fatalf("unmarshal fast profile: %v", err)
	}
	if !fastProf.AetherFastConnect {
		t.Fatalf("expected AetherFastConnect true when set in profile JSON")
	}
	eFast := &Engine{profile: fastProf}
	if !eFast.isAetherFastConnect() {
		t.Fatalf("expected isAetherFastConnect() true when enabled")
	}
}

func TestAetherV159CustomAndPools(t *testing.T) {
	// Helper Aether (Tor/Psiphon) may pass custom endpoint in SavedWarpEndpoint with empty Endpoint.
	helperProf := ClientProfile{
		Mode:                "aether",
		AetherCustomEnabled: true,
		Endpoint:            "",
		SavedWarpEndpoint:   "162.159.199.186:2053",
		MasqueSni:           "",
	}
	spec := parseStrictAetherCustomSpec(helperProf)
	if !spec.Enabled || spec.IP != "162.159.199.186" || spec.Port != 2053 || spec.CustomSni != "" {
		t.Fatalf("unexpected parsed helper custom spec: %+v", spec)
	}
	// Custom MASQUE endpoint normalizer MUST preserve non-standard custom ports instead of rewriting to :443.
	if got := normalizeAetherCustomMaskEndpoint("162.159.199.186:2053"); got != "162.159.199.186:2053" {
		t.Fatalf("expected custom port 2053 preserved, got %q", got)
	}
	if got := normalizeAetherCustomMaskEndpoint("[2606:4700:d0::a29f:c6b7]:8443"); got != "[2606:4700:d0::a29f:c6b7]:8443" {
		t.Fatalf("expected IPv6 custom port preserved, got %q", got)
	}
	// Expanded pools & Deep Scan diversity.
	if len(mciMasqueSubnets) < 40 || len(mciMasqueIPv6Subnets) < 14 || len(defaultWarpFallbackEndpoints) < 24 {
		t.Fatalf("expected expanded Aether pools, got masqueV4=%d masqueV6=%d wgV4=%d",
			len(mciMasqueSubnets), len(mciMasqueIPv6Subnets), len(defaultWarpFallbackEndpoints))
	}
	mNorm, wNorm := buildWarpScanCandidateSets(false, "all")
	mDeep, wDeep := buildWarpScanCandidateSets(true, "all")
	if len(mDeep) <= len(mNorm)+50 || len(wDeep) <= len(wNorm) {
		t.Fatalf("expected deep scan to expand candidate sets significantly: norm=(%d,%d) deep=(%d,%d)",
			len(mNorm), len(wNorm), len(mDeep), len(wDeep))
	}
}

func TestPsiphonV159PlansAndShirOKhorshid(t *testing.T) {
	if got := psiphonTunnelPoolSize("turbo-steady"); got < 5 {
		t.Fatalf("expected upgraded turbo-steady pool size >=5, got %d", got)
	}
	for _, tc := range []struct {
		mode   string
		direct string
		want   string
	}{
		{"direct", "tapdance", "SHADOWSOCKS-OSSH"},
		{"direct", "conjure", "SHADOWSOCKS-OSSH"},
		{"direct", "shadowsocks", "SHADOWSOCKS-OSSH"},
		{"direct", "session-ticket", "UNFRONTED-MEEK-SESSION-TICKET-OSSH"},
		{"turbo-steady", "stealth-hybrid", "SHADOWSOCKS-OSSH"},
		{"turbo-steady", "tapdance-conjure", "SHADOWSOCKS-OSSH"},
	} {
		lim, _, _ := buildPsiphonProtocolPlanWithCdn(tc.mode, tc.direct, "")
		if len(lim) == 0 || lim[0] != tc.want {
			t.Fatalf("plan(%q,%q) = %v, want first %q", tc.mode, tc.direct, lim, tc.want)
		}
		for _, p := range lim {
			if p == "TAPDANCE-OSSH" || p == "CONJURE-OSSH" {
				t.Fatalf("disabled protocol %q leaked into plan(%q,%q): %v", p, tc.mode, tc.direct, lim)
			}
		}
	}
	// Auto standalone mode now seeds a fast/stealth initial wave without hard-locking limit.
	limAuto, initAuto, initCnt := buildPsiphonProtocolPlanWithCdn("auto", "auto", "")
	if limAuto != nil || len(initAuto) < 8 || initCnt < 12 {
		t.Fatalf("expected smart standalone auto wave, got limit=%v init=%v cnt=%d", limAuto, initAuto, initCnt)
	}
	// Hybrid turbo-steady keeps both modern TCP and QUIC transports.
	limHyb, initHyb, _ := buildPsiphonProtocolPlanWithCdn("turbo-steady", "all-hybrid", "")
	if limHyb != nil || len(initHyb) < 7 {
		t.Fatalf("expected rich all-hybrid turbo plan, got limit=%v init=%v", limHyb, initHyb)
	}
}

func TestV1510Fixes(t *testing.T) {
	// 1. Disabled Psiphon protocols must always be rejected and stripped by sanitizer.
	if isValidPsiphonTunnelProtocol("TAPDANCE-OSSH") || isValidPsiphonTunnelProtocol("CONJURE-OSSH") {
		t.Fatalf("TAPDANCE-OSSH and CONJURE-OSSH must be rejected because psiphon-tunnel-core disables them")
	}
	if !isValidPsiphonTunnelProtocol("SHADOWSOCKS-OSSH") || !isValidPsiphonTunnelProtocol("TLS-OSSH") {
		t.Fatalf("SHADOWSOCKS-OSSH and TLS-OSSH must remain valid")
	}
	clean := sanitizePsiphonRuntimeProtocols([]string{"TAPDANCE-OSSH", "TLS-OSSH", "CONJURE-OSSH", "SHADOWSOCKS-OSSH", "TLS-OSSH"})
	if len(clean) != 2 || clean[0] != "TLS-OSSH" || clean[1] != "SHADOWSOCKS-OSSH" {
		t.Fatalf("unexpected sanitized protocols: %v", clean)
	}

	// 2. Beast Mode worker count clamps safely to [20, 150] with default 50.
	if clampPsiphonBeastWorkers(0) != 50 || clampPsiphonBeastWorkers(5) != 20 || clampPsiphonBeastWorkers(99) != 99 || clampPsiphonBeastWorkers(300) != 150 {
		t.Fatalf("unexpected clampPsiphonBeastWorkers behavior")
	}
	if (ClientProfile{}).psiphonBeastWorkerCount() != 50 {
		t.Fatalf("expected default ClientProfile Beast worker count 50")
	}

	// 3. Aether 5-level Scan Mode parsing & profiles.
	ip1, m1 := parseWarpScanIpAndMode("ipv6|turbo", false)
	if ip1 != "ipv6" || m1 != "turbo" {
		t.Fatalf("expected (ipv6, turbo), got (%q, %q)", ip1, m1)
	}
	ip2, m2 := parseWarpScanIpAndMode("all", true)
	if ip2 != "all" || m2 != "thorough" {
		t.Fatalf("expected legacy deepScan fallback (all, thorough), got (%q, %q)", ip2, m2)
	}
	turbo := warpScanProfileForMode("turbo")
	ironclad := warpScanProfileForMode("ironclad")
	verified := warpScanProfileForMode("verified")
	if turbo.earlyStopResults <= 0 || turbo.masqueLimit <= 0 || turbo.workers < 20 {
		t.Fatalf("expected fast bounded turbo scan profile, got %+v", turbo)
	}
	if !verified.verifyPass || !ironclad.verifyPass || !ironclad.useDeepPool || !ironclad.h3All {
		t.Fatalf("expected verified/ironclad verification flags enabled, verified=%+v ironclad=%+v", verified, ironclad)
	}
}

func TestV161ExpandedPoolsAndFlexiblePsiphonEdgeParser(t *testing.T) {
	// 1. Expanded Aether CIDRs and pools must parse cleanly and produce diverse candidates.
	for _, c := range append(append([]string{}, aetherWarpV4Cidrs...), aetherMasqueV4Cidrs...) {
		if _, err := netip.ParsePrefix(c); err != nil {
			t.Fatalf("invalid Aether CIDR %q: %v", c, err)
		}
	}
	if len(defaultWarpFallbackEndpoints) < 60 || len(mciWarpExtraEndpoints) < 120 || len(mciMasqueSubnets) < 120 {
		t.Fatalf("expected massively expanded Aether pools, got wgDefault=%d wgExtra=%d masqueSubnets=%d",
			len(defaultWarpFallbackEndpoints), len(mciWarpExtraEndpoints), len(mciMasqueSubnets))
	}
	if len(sampleEndpointsFromCidrs(aetherMasqueV4Cidrs, []string{"443", "8443"}, 64, 42)) < 50 {
		t.Fatalf("expected sampleEndpointsFromCidrs to emit diverse MASQUE candidates")
	}

	// 2. Expanded Psiphon CDN fronting providers and CIDR pools.
	allPsiphonCidrs := [][]string{
		psiphonFastlyCidrs, psiphonAkamaiCidrs, psiphonCloudFrontCidrs, psiphonCloudflareCidrs,
		psiphonAzureCidrs, psiphonGoogleCidrs, psiphonGcoreCidrs, psiphonBunnyCidrs,
		psiphonCdn77Cidrs, psiphonEdgioCidrs, psiphonArvanCidrs,
	}
	for _, list := range allPsiphonCidrs {
		for _, c := range list {
			if _, err := netip.ParsePrefix(c); err != nil {
				t.Fatalf("invalid Psiphon CDN CIDR %q: %v", c, err)
			}
		}
	}
	for _, prov := range []string{"gcore", "bunny", "cdn77", "edgio", "arvan"} {
		if pool := poolForPsiphonProviderWithMode(prov, false); len(pool) < 5 {
			t.Fatalf("expected non-empty pool for provider %q, got %d", prov, len(pool))
		}
		if sni := psiphonDefaultSniForProvider(prov); sni == "" {
			t.Fatalf("expected default SNI for provider %q", prov)
		}
	}
	if got := len(poolForPsiphonProviderWithMode("auto", true)); got < 300 {
		t.Fatalf("expected deep auto Psiphon CDN pool >= 300, got %d", got)
	}

	// 3. Flexible multi-IP input parser: dot-runs, Persian/Arabic digits, mixed separators, CIDR, invalid rejection.
	if bad := parsePsiphonEdgeIPs("192.2.....1829....9192..."); len(bad) != 0 {
		t.Fatalf("expected invalid fragments rejected, got %v", bad)
	}
	gotDots := parsePsiphonEdgeIPs("104.16.0.1.....104.17.0.2...151.101.2.132:80...")
	if len(gotDots) != 3 || gotDots[0] != "104.16.0.1:443" || gotDots[1] != "104.17.0.2:443" || gotDots[2] != "151.101.2.132:80" {
		t.Fatalf("unexpected dot-run parse result: %v", gotDots)
	}
	gotFa := parsePsiphonEdgeIPs("۱۰۴.۱۶.۰.۱،۱۵۱.۱۰۱.۲.۱۳۲:۸۰؛13.224.161.90|13.224.161.90:443")
	if len(gotFa) != 3 || gotFa[0] != "104.16.0.1:443" || gotFa[1] != "151.101.2.132:80" || gotFa[2] != "13.224.161.90:443" {
		t.Fatalf("unexpected Persian/mixed-sep parse result: %v", gotFa)
	}
	gotCidr := parsePsiphonEdgeIPs("104.16.123.0/24")
	if len(gotCidr) != 8 || !strings.HasPrefix(gotCidr[0], "104.16.123.") {
		t.Fatalf("expected CIDR to expand to 8 valid endpoints, got %v", gotCidr)
	}
}
