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
