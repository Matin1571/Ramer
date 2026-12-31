package transport

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestParseAnyTlsAndSnellURIs(t *testing.T) {
	anySpec, err := ParseAnyTlsURI("anytls://s3cr3tPass@de.example.com:8443?sni=cdn.example.com&alpn=h2,http/1.1&insecure=1#DE%20AnyTLS")
	if err != nil {
		t.Fatalf("ParseAnyTlsURI failed: %v", err)
	}
	if anySpec.Host != "de.example.com" || anySpec.Port != 8443 || anySpec.Password != "s3cr3tPass" {
		t.Fatalf("unexpected anytls spec: %+v", anySpec)
	}
	if anySpec.SNI != "cdn.example.com" || !anySpec.Insecure || len(anySpec.ALPN) != 2 || anySpec.Tag != "DE AnyTLS" {
		t.Fatalf("unexpected anytls tls fields: %+v", anySpec)
	}

	snellSpec, err := ParseSnellURI("snell://my-psk-key@nl.example.com:6160?version=5&obfs=http&obfs-host=www.bing.com#NL%20Snell")
	if err != nil {
		t.Fatalf("ParseSnellURI failed: %v", err)
	}
	if snellSpec.Host != "nl.example.com" || snellSpec.Port != 6160 || snellSpec.PSK != "my-psk-key" || snellSpec.Version != 5 {
		t.Fatalf("unexpected snell spec: %+v", snellSpec)
	}
	if snellSpec.Obfs != "http" || snellSpec.ObfsHost != "www.bing.com" || snellSpec.Tag != "NL Snell" {
		t.Fatalf("unexpected snell obfs fields: %+v", snellSpec)
	}

	if !isAnyTlsEngineMode("anytls") || !isSnellEngineMode("snell") {
		t.Fatal("mode matchers failed")
	}

	// Verify direct Argon2id key derivation matches sing-snell/opensnell/Surge (NO HKDF-SHA1).
	salt := []byte("0123456789abcdef")
	want := argon2.IDKey([]byte("my-psk-key"), salt, 3, 8, 1, 32)
	k16 := deriveSnellKey("my-psk-key", salt, 5)
	if !bytes.Equal(k16, want[:16]) {
		t.Fatalf("snell v5 key mismatch against direct Argon2id[:16]")
	}
	k32 := deriveSnellKey("my-psk-key", salt, 2)
	if !bytes.Equal(k32, want[:32]) {
		t.Fatalf("snell v2 key mismatch against direct Argon2id[:32]")
	}
}

func TestSnellSwapPaddingInvolution(t *testing.T) {
	origPad := []byte{10, 11, 12, 13, 14, 15, 16}
	origCT := []byte{20, 21, 22, 23, 24, 25, 26, 27, 28}
	pad := append([]byte(nil), origPad...)
	ct := append([]byte(nil), origCT...)
	swapSnellPadding(pad, ct)
	if bytes.Equal(pad, origPad) || bytes.Equal(ct, origCT) {
		t.Fatal("swapSnellPadding should interleave even bytes")
	}
	// Involution: applying twice restores original slices
	swapSnellPadding(pad, ct)
	if !bytes.Equal(pad, origPad) || !bytes.Equal(ct, origCT) {
		t.Fatalf("swapSnellPadding not self-inverse: pad=%v ct=%v", pad, ct)
	}
}

func TestSnellV3AndV5FrameRoundTrip(t *testing.T) {
	for _, ver := range []int{2, 3, 4, 5} {
		c1, c2 := net.Pipe()
		keySize := snellChaChaKeySize
		if ver >= 3 {
			keySize = snellAESKeySize
		}
		client := &snellAEADConn{
			Conn: c1, psk: "unit-test-psk", version: ver,
			saltSize: snellSaltSize, keySize: keySize, useV4: ver >= 4,
		}
		server := &snellAEADConn{
			Conn: c2, psk: "unit-test-psk", version: ver,
			saltSize: snellSaltSize, keySize: keySize, useV4: ver >= 4,
		}
		msg := []byte("GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n\r\n")
		errCh := make(chan error, 1)
		go func() {
			_, err := client.Write(msg)
			errCh <- err
		}()
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(server, got); err != nil {
			t.Fatalf("snell v%d server read failed: %v", ver, err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("snell v%d client write failed: %v", ver, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("snell v%d roundtrip mismatch: got %q", ver, string(got))
		}
		_ = c1.Close()
		_ = c2.Close()
	}
}

func TestDrainSnellHttpObfsPreservesSalt(t *testing.T) {
	raw := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n0123456789abcdef"
	br, err := drainSnellHttpObfsResponse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("drainSnellHttpObfsResponse failed: %v", err)
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(br, salt); err != nil {
		t.Fatalf("failed reading trailing salt: %v", err)
	}
	if string(salt) != "0123456789abcdef" {
		t.Fatalf("salt corrupted: got %q", string(salt))
	}
}

func TestAnyTlsCoalescedFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("hello-anytls-mux")
	if err := writeAnyTlsFrame(&buf, anyTlsCmdPSH, 42, payload); err != nil {
		t.Fatalf("writeAnyTlsFrame failed: %v", err)
	}
	cmd, sid, got, err := readAnyTlsFrame(&buf)
	if err != nil {
		t.Fatalf("readAnyTlsFrame failed: %v", err)
	}
	if cmd != anyTlsCmdPSH || sid != 42 || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch: cmd=%d sid=%d payload=%q", cmd, sid, string(got))
	}
}
