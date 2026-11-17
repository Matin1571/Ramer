package transport

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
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

func TestSafeNetTunConcurrentCloseNoPanic(t *testing.T) {
	for cycle := 0; cycle < 10; cycle++ {
		tunDev, snet, err := createSafeNetTun(
			[]netip.Addr{netip.MustParseAddr("172.16.0.2")},
			[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
			1200,
		)
		if err != nil {
			t.Fatalf("createSafeNetTun failed: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			buf := [][]byte{make([]byte, 2048)}
			sizes := []int{0}
			for {
				if _, rErr := tunDev.Read(buf, sizes, 0); rErr != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			dialCtx, dialCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer dialCancel()
			_, _ = snet.DialContext(dialCtx, "tcp", "1.1.1.1:443")
		}()
		go func() {
			defer wg.Done()
			pkt := []byte{0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 6, 0, 0, 172, 16, 0, 2, 1, 1, 1, 1}
			_, _ = tunDev.Write([][]byte{pkt}, 0)
		}()

		time.Sleep(15 * time.Millisecond)
		_ = tunDev.Close()
		_ = tunDev.Close() // idempotent double close
		wg.Wait()
	}
}

func TestRapidStartStopLifecycleAcrossModes(t *testing.T) {
	modes := []map[string]any{
		{"mode": "warp", "warp_mode": "warp", "regime": "normal", "local_socks_addr": "127.0.0.1:0", "connect_timeout_sec": 15},
		{"mode": "warp", "warp_mode": "warp", "regime": "severe", "local_socks_addr": "127.0.0.1:0", "connect_timeout_sec": 15},
		{"mode": "warp", "warp_mode": "warp", "regime": "mci", "local_socks_addr": "127.0.0.1:0", "connect_timeout_sec": 15},
		{"mode": "warp", "warp_mode": "warp-in-warp", "regime": "normal", "local_socks_addr": "127.0.0.1:0", "connect_timeout_sec": 15},
		{"mode": "warp", "warp_mode": "warp-in-warp", "regime": "mci", "local_socks_addr": "127.0.0.1:0", "connect_timeout_sec": 15},
		{"mode": "blackout-dns", "regime": "blackout", "local_socks_addr": "127.0.0.1:0", "connect_timeout_sec": 15},
	}

	for _, m := range modes {
		raw, _ := json.Marshal(m)
		if err := StartTunnel(0, string(raw)); err != nil {
			t.Fatalf("StartTunnel(%v) failed: %v", m["mode"], err)
		}
		time.Sleep(25 * time.Millisecond)
		statsRaw := GetStatsJSON()
		var stats map[string]any
		if err := json.Unmarshal([]byte(statsRaw), &stats); err != nil {
			t.Fatalf("invalid stats json: %s (%v)", statsRaw, err)
		}
		if expectedWarpMode, ok := m["warp_mode"]; ok {
			if stats["warp_mode"] != expectedWarpMode {
				t.Fatalf("expected warp_mode %v, got %v", expectedWarpMode, stats["warp_mode"])
			}
		}
		if expectedRegime, ok := m["regime"]; ok {
			if stats["regime"] != expectedRegime {
				t.Fatalf("expected regime %v, got %v", expectedRegime, stats["regime"])
			}
		}
		StopTunnel()
		StopTunnel()
	}

	afterStop := GetStatsJSON()
	if !strings.Contains(afterStop, `"running":false`) {
		t.Fatalf("expected running:false after StopTunnel, got %s", afterStop)
	}
}

func TestWarpEndpointGeneratorAndScanSchema(t *testing.T) {
	eps := generateRandomWarpEndpoints(12)
	if len(eps) != 12 {
		t.Fatalf("expected 12 random warp endpoints, got %d", len(eps))
	}
	for _, ep := range eps {
		if _, err := netip.ParseAddrPort(ep); err != nil {
			t.Fatalf("invalid generated warp endpoint %q: %v", ep, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	priv, _, _ := GenerateX25519KeyPair()
	hits := scanWarpEndpointsParallel(ctx, priv, defaultWarpPeerPubKey, [3]byte{}, []string{"127.0.0.1:1"}, 1, 2, nil)
	if len(hits) > 1 {
		t.Fatalf("unexpected hit count: %d", len(hits))
	}
}
