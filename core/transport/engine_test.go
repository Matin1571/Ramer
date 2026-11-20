package transport

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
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

	dnsPkt := buildMciDnsDecoy()
	if len(dnsPkt) < 32 {
		t.Fatalf("unexpected DNS decoy packet length: %d", len(dnsPkt))
	}

	bind := newMciMultiBind([3]byte{1, 2, 3}, true)
	if bind == nil || len(bind.slots) != 4 {
		t.Fatalf("expected 4 UDP slots in mciMultiBind")
	}

	if got := normalizeWarpEndpoint("162.159.198.1:443"); got != "162.159.192.1:2408" {
		t.Fatalf("unexpected normalized endpoint: %s", got)
	}

	scanRaw := ScanWarpEndpointsJSON("", "")
	var scanParsed map[string]any
	if err := json.Unmarshal([]byte(scanRaw), &scanParsed); err != nil {
		t.Fatalf("ScanWarpEndpointsJSON returned invalid json: %s (%v)", scanRaw, err)
	}
	if okVal, _ := scanParsed["ok"].(bool); okVal {
		t.Fatalf("expected ScanWarpEndpointsJSON with empty key to return ok=false")
	}
}
