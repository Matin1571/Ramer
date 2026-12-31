package transport

import (
	"bytes"
	"io"
	"strings"
	"testing"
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

	snellSpec, err := ParseSnellURI("snell://my-psk-key@nl.example.com:6160?version=3&obfs=http&obfs-host=www.bing.com#NL%20Snell")
	if err != nil {
		t.Fatalf("ParseSnellURI failed: %v", err)
	}
	if snellSpec.Host != "nl.example.com" || snellSpec.Port != 6160 || snellSpec.PSK != "my-psk-key" || snellSpec.Version != 3 {
		t.Fatalf("unexpected snell spec: %+v", snellSpec)
	}
	if snellSpec.Obfs != "http" || snellSpec.ObfsHost != "www.bing.com" || snellSpec.Tag != "NL Snell" {
		t.Fatalf("unexpected snell obfs fields: %+v", snellSpec)
	}

	if !isAnyTlsEngineMode("anytls") || !isSnellEngineMode("snell") {
		t.Fatal("mode matchers failed")
	}

	// Verify HKDF-SHA1 deterministic output length
	k := hkdfSHA1([]byte("secret"), []byte("salt"), []byte("snell"), 32)
	if len(k) != 32 {
		t.Fatalf("expected 32-byte HKDF key, got %d", len(k))
	}

	// Verify Snell v3 subkey length (16 bytes for AES-128-GCM derived from 32-byte Argon2id master key)
	k16 := deriveSnellSubkey("my-psk-key", []byte("0123456789abcdef"), 16)
	if len(k16) != 16 {
		t.Fatalf("expected 16-byte Snell v3 key, got %d", len(k16))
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
