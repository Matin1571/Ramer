package transport

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"syscall"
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

func TestSafeWarpBindIPv4AndParse(t *testing.T) {
	bind := newSafeWarpBind()
	if bind.BatchSize() != 1 {
		t.Fatalf("expected BatchSize == 1, got %d", bind.BatchSize())
	}
	fns, port, err := bind.Open(0)
	if err != nil {
		t.Fatalf("safeWarpBind.Open(0) failed: %v", err)
	}
	if len(fns) == 0 || port == 0 {
		t.Fatalf("expected non-empty receive funcs and bound port, got fns=%d port=%d", len(fns), port)
	}
	ep, err := bind.ParseEndpoint("162.159.192.1:2408")
	if err != nil {
		t.Fatalf("ParseEndpoint failed: %v", err)
	}
	if !ep.DstIP().Is4() || ep.DstToString() != "162.159.192.1:2408" {
		t.Fatalf("unexpected parsed endpoint: %s (is4=%v)", ep.DstToString(), ep.DstIP().Is4())
	}
	if err := bind.Close(); err != nil {
		t.Fatalf("safeWarpBind.Close() failed: %v", err)
	}
}

func TestSafeNetTunMultiPacketDrainAndRealFdLifecycle(t *testing.T) {
	modes := []map[string]any{
		{"mode": "warp", "warp_mode": "warp", "regime": "normal", "local_socks_addr": "127.0.0.1:0", "connect_timeout_sec": 15},
		{"mode": "warp", "warp_mode": "warp", "regime": "mci", "local_socks_addr": "127.0.0.1:0", "connect_timeout_sec": 15},
		{"mode": "warp", "warp_mode": "warp-in-warp", "regime": "mci", "local_socks_addr": "127.0.0.1:0", "connect_timeout_sec": 15},
	}
	for i := 0; i < 6; i++ {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatalf("Socketpair failed: %v", err)
		}
		raw, _ := json.Marshal(modes[i%len(modes)])
		if sErr := StartTunnel(int64(fds[0]), string(raw)); sErr != nil {
			_ = syscall.Close(fds[0])
			_ = syscall.Close(fds[1])
			t.Fatalf("StartTunnel(real fd) cycle %d failed: %v", i, sErr)
		}
		time.Sleep(35 * time.Millisecond)
		StopTunnel()
		_ = syscall.Close(fds[1])
	}
}

func TestWarpInitiationMac1BeforeReserved(t *testing.T) {
	priv, _, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair failed: %v", err)
	}
	res := [3]byte{148, 120, 148}
	pkt, hs, err := buildWarpInitiationPacket(priv, defaultWarpPeerPubKey, res)
	if err != nil || hs == nil {
		t.Fatalf("buildWarpInitiationPacket failed: %v", err)
	}
	if len(pkt) != 148 {
		t.Fatalf("expected 148-byte WireGuard initiation packet, got %d", len(pkt))
	}
	if pkt[0] != 1 || pkt[1] != res[0] || pkt[2] != res[1] || pkt[3] != res[2] {
		t.Fatalf("unexpected header reserved bytes: %v", pkt[:4])
	}
}
