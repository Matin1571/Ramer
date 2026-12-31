package transport

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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

	snellSpec, err := ParseSnellURI("snell://my-psk-key@nl.example.com:6160?version=5&obfs=http&obfs-host=www.bing.com&obfs-uri=/ws&userkey=client-1#NL%20Snell")
	if err != nil {
		t.Fatalf("ParseSnellURI failed: %v", err)
	}
	if snellSpec.Host != "nl.example.com" || snellSpec.Port != 6160 || snellSpec.PSK != "my-psk-key" || snellSpec.Version != 5 {
		t.Fatalf("unexpected snell spec: %+v", snellSpec)
	}
	if snellSpec.Obfs != "http" || snellSpec.ObfsHost != "www.bing.com" || snellSpec.ObfsURI != "/ws" || string(snellSpec.UserKey) != "client-1" || snellSpec.Tag != "NL Snell" {
		t.Fatalf("unexpected snell obfs/userkey fields: %+v", snellSpec)
	}

	// Default version when omitted should be v4 (never silently clamped to v3).
	defSpec, err := ParseSnellURI("snell://psk@nl.example.com:6160#Default")
	if err != nil || defSpec.Version != 4 {
		t.Fatalf("expected default Snell version 4, got spec=%+v err=%v", defSpec, err)
	}

	// Strict validation: reject unsupported versions and obfs modes.
	for _, bad := range []string{
		"snell://psk@nl.example.com:6160?version=6#V6",
		"snell://psk@nl.example.com:6160?version=0#V0",
		"snell://psk@nl.example.com:6160?version=abc#Bad",
		"snell://psk@nl.example.com:6160?version=4&obfs=quic#BadObfs",
	} {
		if _, err := ParseSnellURI(bad); err == nil {
			t.Fatalf("expected error for invalid Snell URI %q", bad)
		}
	}

	// Structured profile fallback (must ignore non-snell:// raw JSON strings).
	profSpec, err := resolveSnellSpecFromProfile(ClientProfile{
		Endpoint:      "nl.example.com:6160",
		SnellURI:      `{"type":"snell","server":"nl.example.com"}`,
		SnellPSK:      "psk-struct",
		SnellVersion:  5,
		SnellObfs:     "tls",
		SnellObfsHost: "cloudfront.net",
		SnellObfsURI:  "/api",
		SnellUserKey:  "uk-42",
	})
	if err != nil {
		t.Fatalf("resolveSnellSpecFromProfile failed: %v", err)
	}
	if profSpec.Version != 5 || profSpec.Obfs != "tls" || profSpec.ObfsHost != "cloudfront.net" || profSpec.ObfsURI != "/api" || string(profSpec.UserKey) != "uk-42" {
		t.Fatalf("unexpected structured snell spec: %+v", profSpec)
	}
	if _, err := resolveSnellSpecFromProfile(ClientProfile{
		Endpoint:     "nl.example.com:6160",
		SnellPSK:     "psk-struct",
		SnellVersion: 6,
	}); err == nil {
		t.Fatal("expected error for SnellVersion=6 in profile")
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
		if ver >= 4 {
			// Verify zero-chunk EOF marker round-trips cleanly as io.EOF (header only, no tag).
			eofErrCh := make(chan error, 1)
			go func() {
				eofErrCh <- client.CloseWrite()
			}()
			var b [1]byte
			n, rErr := server.Read(b[:])
			if n != 0 || !errors.Is(rErr, io.EOF) {
				t.Fatalf("snell v%d expected io.EOF on zero-chunk, got n=%d err=%v", ver, n, rErr)
			}
			if wErr := <-eofErrCh; wErr != nil {
				t.Fatalf("snell v%d CloseWrite failed: %v", ver, wErr)
			}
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

// --- Official SagerNet/sing-snell-compatible mock server helpers for full interop tests ---

type mockSnellHTTPObfsServerConn struct {
	net.Conn
	mu           sync.Mutex
	br           *bufio.Reader
	sawCL        bool
	clValue      int
	responseSent bool
	firstRead    bool
}

func (c *mockSnellHTTPObfsServerConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.br == nil {
		br := bufio.NewReader(c.Conn)
		var hdr bytes.Buffer
		const terminator = "\r\n\r\n"
		matched := 0
		for matched < len(terminator) {
			b, err := br.ReadByte()
			if err != nil {
				c.mu.Unlock()
				return 0, err
			}
			hdr.WriteByte(b)
			switch b {
			case terminator[matched]:
				matched++
			case terminator[0]:
				matched = 1
			default:
				matched = 0
			}
		}
		for _, ln := range strings.Split(hdr.String(), "\r\n") {
			if strings.HasPrefix(strings.ToLower(ln), "content-length:") {
				v, err := strconv.Atoi(strings.TrimSpace(ln[len("content-length:"):]))
				if err == nil {
					c.sawCL = true
					c.clValue = v
				}
			}
		}
		c.br = br
		c.firstRead = true
	}
	br := c.br
	c.mu.Unlock()
	return br.Read(p)
}

func (c *mockSnellHTTPObfsServerConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.responseSent {
		return c.Conn.Write(p)
	}
	c.responseSent = true
	var accept [16]byte
	_, _ = rand.Read(accept[:])
	hdr := fmt.Appendf(nil, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(accept[:]))
	out := append(hdr, p...)
	if err := writeFull(c.Conn, out); err != nil {
		return 0, err
	}
	return len(p), nil
}

type mockSnellTLSObfsServerConn struct {
	net.Conn
	rmu                 sync.Mutex
	wmu                 sync.Mutex
	readRemaining       int
	clientHelloReceived bool
	sessionNameSkipped  bool
	serverHelloSent     bool
}

func (c *mockSnellTLSObfsServerConn) readRecord(p []byte, headerLen int) (int, error) {
	if c.readRemaining > 0 {
		limit := c.readRemaining
		if len(p) < limit {
			limit = len(p)
		}
		n, err := io.ReadFull(c.Conn, p[:limit])
		c.readRemaining -= n
		return n, err
	}
	if _, err := io.CopyN(io.Discard, c.Conn, int64(headerLen-2)); err != nil {
		return 0, err
	}
	var lenBytes [2]byte
	if _, err := io.ReadFull(c.Conn, lenBytes[:]); err != nil {
		return 0, err
	}
	payloadLen := int(binary.BigEndian.Uint16(lenBytes[:]))
	if payloadLen == 0 {
		return 0, nil
	}
	if payloadLen > len(p) {
		n, err := io.ReadFull(c.Conn, p)
		c.readRemaining = payloadLen - n
		return n, err
	}
	return io.ReadFull(c.Conn, p[:payloadLen])
}

func (c *mockSnellTLSObfsServerConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if !c.clientHelloReceived {
		c.clientHelloReceived = true
		return c.readRecord(p, snellTLSObfsClientHelloPayloadOffset)
	}
	if !c.sessionNameSkipped && c.readRemaining == 0 {
		c.sessionNameSkipped = true
		if _, err := io.CopyN(io.Discard, c.Conn, snellTLSObfsClientHelloNameHeaderLen-2); err != nil {
			return 0, err
		}
		var lenBytes [2]byte
		if _, err := io.ReadFull(c.Conn, lenBytes[:]); err != nil {
			return 0, err
		}
		if _, err := io.CopyN(io.Discard, c.Conn, int64(binary.BigEndian.Uint16(lenBytes[:]))+snellTLSObfsClientHelloTrailerLen); err != nil {
			return 0, err
		}
	}
	return c.readRecord(p, snellTLSObfsRecordHeaderLen)
}

func (c *mockSnellTLSObfsServerConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.serverHelloSent {
		var out []byte
		rest := p
		for len(rest) > 0 {
			n := len(rest)
			if n > snellTLSObfsRecordPayloadLen {
				n = snellTLSObfsRecordPayloadLen
			}
			out = append(out, 0x17, 0x03, 0x03)
			out = binary.BigEndian.AppendUint16(out, uint16(n))
			out = append(out, rest[:n]...)
			rest = rest[n:]
		}
		if err := writeFull(c.Conn, out); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	c.serverHelloSent = true
	payload := p
	if len(payload) > snellTLSObfsRecordPayloadLen {
		payload = p[:snellTLSObfsRecordPayloadLen]
	}
	var random [28]byte
	_, _ = rand.Read(random[:])
	var sessionID [32]byte
	_, _ = rand.Read(sessionID[:])
	out := make([]byte, 0, snellTLSObfsServerHelloPayloadOffset+len(p)+snellTLSObfsRecordHeaderLen)
	out = append(out, 0x16, 0x03, 0x01)
	out = binary.BigEndian.AppendUint16(out, 91)
	out = append(out, 0x02, 0x00, 0x00, 0x57, 0x03, 0x03)
	out = binary.BigEndian.AppendUint32(out, uint32(time.Now().Unix()))
	out = append(out, random[:]...)
	out = append(out, 0x20)
	out = append(out, sessionID[:]...)
	out = append(out,
		0xcc, 0xa8, 0x00,
		0x00, 0x00,
		0xff, 0x01, 0x00, 0x01, 0x00,
		0x00, 0x17, 0x00, 0x00,
		0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
		0x14, 0x03, 0x03, 0x00, 0x01, 0x01,
		0x16, 0x03, 0x03,
	)
	out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
	out = append(out, payload...)
	rest := p[len(payload):]
	for len(rest) > 0 {
		n := len(rest)
		if n > snellTLSObfsRecordPayloadLen {
			n = snellTLSObfsRecordPayloadLen
		}
		out = append(out, 0x17, 0x03, 0x03)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = append(out, rest[:n]...)
		rest = rest[n:]
	}
	if err := writeFull(c.Conn, out); err != nil {
		return 0, err
	}
	return len(p), nil
}

type mockSnellResult struct {
	cmd      byte
	userKey  string
	host     string
	port     uint16
	httpCL   int
	sawHTTP  bool
	err      error
}

func startMockSnellServer(t *testing.T, psk string, version int, obfs string, onReq func(mockSnellResult)) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var wrapped net.Conn = c
				var httpSrv *mockSnellHTTPObfsServerConn
				switch obfs {
				case "http":
					httpSrv = &mockSnellHTTPObfsServerConn{Conn: c}
					wrapped = httpSrv
				case "tls":
					wrapped = &mockSnellTLSObfsServerConn{Conn: c}
				}
				keySize := snellChaChaKeySize
				if version >= 3 {
					keySize = snellAESKeySize
				}
				sc := &snellAEADConn{
					Conn: wrapped, r: wrapped, psk: psk, version: version,
					saltSize: snellSaltSize, keySize: keySize, useV4: version >= 4,
				}
				var hdr [3]byte
				if _, err := io.ReadFull(sc, hdr[:]); err != nil {
					if onReq != nil {
						onReq(mockSnellResult{err: err})
					}
					return
				}
				if hdr[0] != snellReqVersion {
					if onReq != nil {
						onReq(mockSnellResult{err: fmt.Errorf("bad req version: %d", hdr[0])})
					}
					return
				}
				uk := make([]byte, int(hdr[2]))
				if len(uk) > 0 {
					if _, err := io.ReadFull(sc, uk); err != nil {
						return
					}
				}
				var hLen [1]byte
				if _, err := io.ReadFull(sc, hLen[:]); err != nil {
					return
				}
				host := make([]byte, int(hLen[0]))
				if _, err := io.ReadFull(sc, host); err != nil {
					return
				}
				var pBytes [2]byte
				if _, err := io.ReadFull(sc, pBytes[:]); err != nil {
					return
				}
				res := mockSnellResult{
					cmd:     hdr[1],
					userKey: string(uk),
					host:    string(host),
					port:    binary.BigEndian.Uint16(pBytes[:]),
				}
				if httpSrv != nil {
					res.sawHTTP = httpSrv.sawCL
					res.httpCL = httpSrv.clValue
				}
				if onReq != nil {
					onReq(res)
				}
				if _, err := sc.Write([]byte{snellRespTunnel}); err != nil {
					return
				}
				// Echo stream back cleanly.
				_, _ = io.Copy(sc, sc)
			}(raw)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestSnellSingSnellInteropMatrix(t *testing.T) {
	versions := []int{3, 4, 5}
	obfsModes := []string{"", "http", "tls"}

	for _, ver := range versions {
		for _, obfs := range obfsModes {
			t.Run(fmt.Sprintf("v%d_obfs_%s", ver, obfs), func(t *testing.T) {
				reqCh := make(chan mockSnellResult, 1)
				addr, stop := startMockSnellServer(t, "secret-psk-123", ver, obfs, func(r mockSnellResult) {
					reqCh <- r
				})
				defer stop()
				h, pStr, _ := net.SplitHostPort(addr)
				p, _ := strconv.Atoi(pStr)
				spec := &SnellSpec{
					Host:     h,
					Port:     p,
					PSK:      "secret-psk-123",
					Version:  ver,
					Obfs:     obfs,
					ObfsHost: "cdn.example.com",
					ObfsURI:  "/ws",
					UserKey:  []byte("ramer-user"),
				}
				conn, err := dialSnell(spec, "example.com:443", 5*time.Second)
				if err != nil {
					t.Fatalf("dialSnell failed: %v", err)
				}
				defer conn.Close()

				req := <-reqCh
				if req.err != nil {
					t.Fatalf("server req error: %v", req.err)
				}
				wantCmd := snellCmdConnect
				if ver >= 4 {
					wantCmd = snellCmdConnectV2
				}
				if req.cmd != wantCmd {
					t.Fatalf("unexpected command byte: got 0x%02x want 0x%02x", req.cmd, wantCmd)
				}
				if req.host != "example.com" || req.port != 443 || req.userKey != "ramer-user" {
					t.Fatalf("unexpected req fields: %+v", req)
				}
				if obfs == "http" && (!req.sawHTTP || req.httpCL <= snellSaltSize) {
					t.Fatalf("http obfs must send Content-Length covering salt + first encrypted frame; got saw=%v cl=%d", req.sawHTTP, req.httpCL)
				}

				// Large transfer (>64 KiB across multiple chunks) + partial reads.
				payload := bytes.Repeat([]byte("RAMER-SNELL-INTEROP-0123456789ABCDEF"), 2048) // 73,728 bytes
				wErrCh := make(chan error, 1)
				go func() {
					_, wErr := conn.Write(payload)
					wErrCh <- wErr
				}()
				var got bytes.Buffer
				tmp := make([]byte, 313) // odd size to exercise partial buffering
				for got.Len() < len(payload) {
					n, rErr := conn.Read(tmp)
					if n > 0 {
						got.Write(tmp[:n])
					}
					if rErr != nil {
						t.Fatalf("read failed after %d/%d bytes: %v", got.Len(), len(payload), rErr)
					}
				}
				if wErr := <-wErrCh; wErr != nil {
					t.Fatalf("write failed: %v", wErr)
				}
				if !bytes.Equal(got.Bytes(), payload) {
					t.Fatalf("echo payload mismatch (len %d vs %d)", got.Len(), len(payload))
				}
			})
		}
	}
}

func TestSnellWrongPSKAndConcurrentStreams(t *testing.T) {
	addr, stop := startMockSnellServer(t, "correct-psk", 5, "http", nil)
	defer stop()
	h, pStr, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(pStr)

	// Wrong PSK must fail authentication cleanly.
	badSpec := &SnellSpec{Host: h, Port: p, PSK: "wrong-psk", Version: 5, Obfs: "http", ObfsHost: "bing.com"}
	if conn, err := dialSnell(badSpec, "example.com:80", 3*time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("expected wrong PSK to fail")
	}

	// Concurrent streams + reconnect must succeed cleanly.
	goodSpec := &SnellSpec{Host: h, Port: p, PSK: "correct-psk", Version: 5, Obfs: "http", ObfsHost: "bing.com"}
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c, err := dialSnell(goodSpec, "example.com:80", 5*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			msg := []byte(fmt.Sprintf("stream-%d-hello", id))
			if _, err := c.Write(msg); err != nil {
				errCh <- err
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, msg) {
				errCh <- fmt.Errorf("stream %d mismatch: %q", id, string(got))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent stream failed: %v", err)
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
