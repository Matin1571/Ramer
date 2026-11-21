package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	wpPsiphon "github.com/bepass-org/warp-plus/psiphon"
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

	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_ = wpPsiphon.RunPsiphon(
		ctx,
		logger,
		netip.MustParseAddrPort("127.0.0.1:1"),
		t.TempDir(),
		netip.MustParseAddrPort("127.0.0.1:0"),
		"",
	)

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
	if bind == nil || len(bind.slots) != 8 {
		t.Fatalf("expected 8 UDP slots in mciMultiBind")
	}
	if _, _, err := bind.Open(0); err == nil {
		defer bind.Close()
		if ep, epErr := bind.ParseEndpoint("127.0.0.1:2408"); epErr == nil {
			bind.lastRotateNano.Store(time.Now().Add(-2 * time.Second).UnixNano())
			dataPkt := make([]byte, 64)
			dataPkt[0] = 4
			for i := 0; i < 15; i++ {
				_ = bind.Send([][]byte{dataPkt}, ep)
			}
			if bind.activeIdx.Load() == 0 {
				t.Fatalf("expected mciMultiBind to rotate slot after txSinceRx >= 14 asymmetric streak")
			}
		}
	}

	if got := normalizeWarpEndpoint("162.159.198.1:443"); got != "162.159.192.1:2408" {
		t.Fatalf("unexpected normalized endpoint: %s", got)
	}

	// Test sliding-window trickle detection in mciMultiBind even when tiny RX packets trickle back
	bindTrickle := newMciMultiBind([3]byte{0, 0, 0}, false)
	if _, _, bErr := bindTrickle.Open(0); bErr == nil {
		defer bindTrickle.Close()
		if ep, epErr := bindTrickle.ParseEndpoint("127.0.0.1:2408"); epErr == nil {
			bindTrickle.lastRotateNano.Store(time.Now().Add(-1500 * time.Millisecond).UnixNano())
			bindTrickle.winStartNano.Store(time.Now().Add(-700 * time.Millisecond).UnixNano())
			bigData := make([]byte, 1024)
			bigData[0] = 4
			for i := 0; i < 9; i++ {
				bindTrickle.recordRxBytes(64) // trickle RX must not reset window rotation
				_ = bindTrickle.Send([][]byte{bigData}, ep)
			}
			if bindTrickle.activeIdx.Load() == 0 {
				t.Fatalf("expected sliding-window trickle detector to rotate UDP slot despite small RX")
			}
		}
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

	// Test MCI swarm leg round-robin & penalty demotion
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	legA := &mciSwarmLeg{id: "leg-a", kind: "wg", ep: "162.159.192.2:942"}
	legB := &mciSwarmLeg{id: "leg-b", kind: "socks", socksAddr: "127.0.0.1:19999"}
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
