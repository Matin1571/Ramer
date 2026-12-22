package transport

import "testing"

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
}
