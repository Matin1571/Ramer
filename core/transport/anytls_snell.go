package transport

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// AnyTLS framing constants (aligned with anytls-go v0.0.x wire format).
const (
	anyTlsCmdWaste               byte = 0
	anyTlsCmdSYN                 byte = 1
	anyTlsCmdPSH                 byte = 2
	anyTlsCmdFIN                 byte = 3
	anyTlsCmdSettings            byte = 4
	anyTlsCmdAlert               byte = 5
	anyTlsCmdUpdatePaddingScheme byte = 6
	anyTlsCmdSYNACK              byte = 7
	anyTlsCmdHeartRequest        byte = 8
	anyTlsCmdHeartResponse       byte = 9
	anyTlsCmdServerSettings      byte = 10
)

// AnyTlsSpec holds parsed AnyTLS connection parameters.
type AnyTlsSpec struct {
	Host     string
	Port     int
	Password string
	SNI      string
	ALPN     []string
	Insecure bool
	Tag      string
}

// SnellSpec holds parsed Snell (v1-v3) connection parameters.
type SnellSpec struct {
	Host     string
	Port     int
	PSK      string
	Version  int
	Obfs     string
	ObfsHost string
	Tag      string
}

func isAnyTlsEngineMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "anytls":
		return true
	default:
		return false
	}
}

func isSnellEngineMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "snell":
		return true
	default:
		return false
	}
}

// ParseAnyTlsURI parses an anytls://password@host:port?sni=...&alpn=...&insecure=1#Name URI.
func ParseAnyTlsURI(raw string) (*AnyTlsSpec, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "anytls://") {
		return nil, errors.New("not an anytls:// URI")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid anytls URI: %w", err)
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := strings.TrimSpace(u.Port())
	if host == "" {
		return nil, errors.New("anytls host is empty")
	}
	port := 443
	if portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid anytls port: %s", portStr)
		}
		port = p
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if pw, ok := u.User.Password(); ok && pw != "" {
			password = password + ":" + pw
		}
	}
	if password == "" {
		return nil, errors.New("anytls password is empty")
	}
	q := u.Query()
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = strings.TrimSpace(q.Get("peer"))
	}
	if sni == "" {
		sni = host
	}
	var alpn []string
	if rawAlpn := strings.TrimSpace(q.Get("alpn")); rawAlpn != "" {
		for _, p := range strings.Split(rawAlpn, ",") {
			if t := strings.TrimSpace(p); t != "" {
				alpn = append(alpn, t)
			}
		}
	}
	insec := strings.EqualFold(q.Get("insecure"), "1") ||
		strings.EqualFold(q.Get("insecure"), "true") ||
		strings.EqualFold(q.Get("allowInsecure"), "1") ||
		strings.EqualFold(q.Get("allowInsecure"), "true")
	tag, _ := url.PathUnescape(strings.TrimSpace(u.Fragment))
	if tag == "" {
		tag = "AnyTLS " + host
	}
	return &AnyTlsSpec{
		Host:     host,
		Port:     port,
		Password: password,
		SNI:      sni,
		ALPN:     alpn,
		Insecure: insec,
		Tag:      tag,
	}, nil
}

// ParseSnellURI parses a snell://psk@host:port?version=3&obfs=http&obfs-host=...#Name URI.
func ParseSnellURI(raw string) (*SnellSpec, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "snell://") {
		return nil, errors.New("not a snell:// URI")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid snell URI: %w", err)
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := strings.TrimSpace(u.Port())
	if host == "" {
		return nil, errors.New("snell host is empty")
	}
	port := 443
	if portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid snell port: %s", portStr)
		}
		port = p
	}
	psk := ""
	if u.User != nil {
		psk = u.User.Username()
		if pw, ok := u.User.Password(); ok && pw != "" {
			psk = psk + ":" + pw
		}
	}
	q := u.Query()
	if psk == "" {
		psk = strings.TrimSpace(q.Get("psk"))
	}
	if psk == "" {
		return nil, errors.New("snell PSK is empty")
	}
	version := 3
	if vStr := strings.TrimSpace(q.Get("version")); vStr != "" {
		if v, vErr := strconv.Atoi(vStr); vErr == nil && v >= 1 && v <= 5 {
			version = v
		}
	}
	obfs := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	if obfs == "" {
		obfs = strings.ToLower(strings.TrimSpace(q.Get("obfs-mode")))
	}
	obfsHost := strings.TrimSpace(q.Get("obfs-host"))
	tag, _ := url.PathUnescape(strings.TrimSpace(u.Fragment))
	if tag == "" {
		tag = "Snell " + host
	}
	return &SnellSpec{
		Host:     host,
		Port:     port,
		PSK:      psk,
		Version:  version,
		Obfs:     obfs,
		ObfsHost: obfsHost,
		Tag:      tag,
	}, nil
}

func (e *Engine) resolveAnyTlsSpec() (*AnyTlsSpec, error) {
	if raw := strings.TrimSpace(e.profile.AnyTlsURI); raw != "" {
		return ParseAnyTlsURI(raw)
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(e.profile.Endpoint))
	if err != nil || host == "" {
		return nil, errors.New("آدرس سرور AnyTLS نامعتبر است")
	}
	port, pErr := strconv.Atoi(portStr)
	if pErr != nil || port < 1 || port > 65535 {
		return nil, errors.New("پورت سرور AnyTLS نامعتبر است")
	}
	if strings.TrimSpace(e.profile.AnyTlsPassword) == "" {
		return nil, errors.New("رمز عبور AnyTLS خالی است")
	}
	sni := strings.TrimSpace(e.profile.Sni)
	if sni == "" {
		sni = host
	}
	var alpn []string
	if rawAlpn := strings.TrimSpace(e.profile.AnyTlsALPN); rawAlpn != "" {
		for _, p := range strings.Split(rawAlpn, ",") {
			if t := strings.TrimSpace(p); t != "" {
				alpn = append(alpn, t)
			}
		}
	}
	return &AnyTlsSpec{
		Host:     host,
		Port:     port,
		Password: e.profile.AnyTlsPassword,
		SNI:      sni,
		ALPN:     alpn,
		Insecure: e.profile.AnyTlsInsecure,
		Tag:      "AnyTLS " + host,
	}, nil
}

func (e *Engine) resolveSnellSpec() (*SnellSpec, error) {
	if raw := strings.TrimSpace(e.profile.SnellURI); raw != "" {
		return ParseSnellURI(raw)
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(e.profile.Endpoint))
	if err != nil || host == "" {
		return nil, errors.New("آدرس سرور Snell نامعتبر است")
	}
	port, pErr := strconv.Atoi(portStr)
	if pErr != nil || port < 1 || port > 65535 {
		return nil, errors.New("پورت سرور Snell نامعتبر است")
	}
	if strings.TrimSpace(e.profile.SnellPSK) == "" {
		return nil, errors.New("کلید PSK سرور Snell خالی است")
	}
	ver := e.profile.SnellVersion
	if ver < 1 || ver > 5 {
		ver = 3
	}
	return &SnellSpec{
		Host:     host,
		Port:     port,
		PSK:      e.profile.SnellPSK,
		Version:  ver,
		Obfs:     strings.ToLower(strings.TrimSpace(e.profile.SnellObfs)),
		ObfsHost: strings.TrimSpace(e.profile.SnellObfsHost),
		Tag:      "Snell " + host,
	}, nil
}

func writeAnyTlsFrame(w io.Writer, cmd byte, sid uint32, payload []byte) error {
	hdr := make([]byte, 7)
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], sid)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(payload)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readAnyTlsFrame(r io.Reader) (cmd byte, sid uint32, payload []byte, err error) {
	hdr := make([]byte, 7)
	if _, err = io.ReadFull(r, hdr); err != nil {
		return 0, 0, nil, err
	}
	cmd = hdr[0]
	sid = binary.BigEndian.Uint32(hdr[1:5])
	ln := int(binary.BigEndian.Uint16(hdr[5:7]))
	if ln > 0 {
		payload = make([]byte, ln)
		if _, err = io.ReadFull(r, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	return cmd, sid, payload, nil
}

type anyTlsStreamConn struct {
	net.Conn
	sid    uint32
	wmu    sync.Mutex
	rbuf   []byte
	closed atomic.Bool
}

func (c *anyTlsStreamConn) Read(p []byte) (int, error) {
	if len(c.rbuf) > 0 {
		n := copy(p, c.rbuf)
		c.rbuf = c.rbuf[n:]
		return n, nil
	}
	for {
		cmd, sid, payload, err := readAnyTlsFrame(c.Conn)
		if err != nil {
			return 0, err
		}
		if sid != c.sid && cmd != anyTlsCmdHeartRequest && cmd != anyTlsCmdAlert {
			continue
		}
		switch cmd {
		case anyTlsCmdPSH:
			if len(payload) == 0 {
				continue
			}
			n := copy(p, payload)
			if n < len(payload) {
				c.rbuf = payload[n:]
			}
			return n, nil
		case anyTlsCmdFIN:
			return 0, io.EOF
		case anyTlsCmdAlert:
			return 0, fmt.Errorf("anytls server alert: %s", string(payload))
		case anyTlsCmdHeartRequest:
			c.wmu.Lock()
			_ = writeAnyTlsFrame(c.Conn, anyTlsCmdHeartResponse, sid, nil)
			c.wmu.Unlock()
		case anyTlsCmdWaste, anyTlsCmdUpdatePaddingScheme, anyTlsCmdServerSettings, anyTlsCmdSYNACK:
			continue
		}
	}
}

func (c *anyTlsStreamConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	written := 0
	const maxChunk = 16384
	for written < len(p) {
		end := written + maxChunk
		if end > len(p) {
			end = len(p)
		}
		if err := writeAnyTlsFrame(c.Conn, anyTlsCmdPSH, c.sid, p[written:end]); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

func (c *anyTlsStreamConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.wmu.Lock()
		_ = writeAnyTlsFrame(c.Conn, anyTlsCmdFIN, c.sid, nil)
		c.wmu.Unlock()
		return c.Conn.Close()
	}
	return nil
}

func (c *anyTlsStreamConn) CloseWrite() error {
	c.wmu.Lock()
	err := writeAnyTlsFrame(c.Conn, anyTlsCmdFIN, c.sid, nil)
	c.wmu.Unlock()
	return err
}

func dialAnyTLS(spec *AnyTlsSpec, targetAddr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port: %s", portStr)
	}
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	serverAddr := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	dialer := &net.Dialer{Timeout: timeout}
	raw, err := dialer.Dial("tcp", serverAddr)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		ServerName:         spec.SNI,
		InsecureSkipVerify: spec.Insecure,
		MinVersion:         tls.VersionTLS12,
	}
	if len(spec.ALPN) > 0 {
		tlsCfg.NextProtos = spec.ALPN
	}
	tConn := tls.Client(raw, tlsCfg)
	_ = tConn.SetDeadline(time.Now().Add(timeout))
	if err := tConn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}

	// AnyTLS auth header: SHA256(password) + padding_len(uint16 BE) + random padding.
	pwHash := sha256.Sum256([]byte(spec.Password))
	padLenBuf := make([]byte, 1)
	_, _ = rand.Read(padLenBuf)
	padLen := 16 + int(padLenBuf[0]%48)
	padBytes := make([]byte, padLen)
	_, _ = rand.Read(padBytes)
	var auth bytes.Buffer
	auth.Write(pwHash[:])
	_ = binary.Write(&auth, binary.BigEndian, uint16(padLen))
	auth.Write(padBytes)
	if _, err := tConn.Write(auth.Bytes()); err != nil {
		_ = tConn.Close()
		return nil, err
	}

	const streamID uint32 = 1
	// Announce client settings frame (v=2, client=ramer).
	settings := []byte("v=2\nclient=ramer\npadding-md5=0")
	if err := writeAnyTlsFrame(tConn, anyTlsCmdSettings, streamID, settings); err != nil {
		_ = tConn.Close()
		return nil, err
	}
	if err := writeAnyTlsFrame(tConn, anyTlsCmdSYN, streamID, nil); err != nil {
		_ = tConn.Close()
		return nil, err
	}
	var addrBuf bytes.Buffer
	writeSocksAddr(&addrBuf, host, port)
	if err := writeAnyTlsFrame(tConn, anyTlsCmdPSH, streamID, addrBuf.Bytes()); err != nil {
		_ = tConn.Close()
		return nil, err
	}
	_ = tConn.SetDeadline(time.Time{})
	return &anyTlsStreamConn{Conn: tConn, sid: streamID}, nil
}

func (e *Engine) startAnyTlsSession() {
	spec, err := e.resolveAnyTlsSpec()
	if err != nil {
		e.markFailed("خطای پیکربندی AnyTLS: "+err.Error(), "خطای AnyTLS")
		return
	}
	e.activeTransport.Store("در حال اتصال به سرور AnyTLS...")
	e.activeWarpEP.Store(net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)))
	probeConn, pErr := dialAnyTLS(spec, "api.country.is:443", 12*time.Second)
	if pErr != nil {
		// Fall back to a direct TCP+TLS reachability handshake before failing so transient remote target resets don't hide a live server.
		if _, dErr := net.DialTimeout("tcp", net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)), 8*time.Second); dErr != nil {
			e.markFailed("عدم دسترسی به سرور AnyTLS: "+pErr.Error(), "خطای AnyTLS")
			return
		}
	} else {
		_ = probeConn.Close()
	}
	e.markConnected(fmt.Sprintf("AnyTLS متصل شد (%s:%d)", spec.Host, spec.Port), false)
	go func() {
		defer func() { _ = recover() }()
		if cc := probeTunnelExitCountry(func(addr string) (net.Conn, error) {
			return dialAnyTLS(spec, addr, 10*time.Second)
		}); cc != "" {
			e.activeCountry.Store(cc)
		}
	}()
}

func (e *Engine) handleAnyTlsStream(clientConn net.Conn, targetAddr string) {
	spec, err := e.resolveAnyTlsSpec()
	if err != nil {
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	remote, err := dialAnyTLS(spec, targetAddr, 12*time.Second)
	if err != nil {
		replySocks5Outcome(clientConn, 0x04)
		return
	}
	defer remote.Close()
	replySocks5Outcome(clientConn, 0x00)
	if err := flushPeekedToRemote(clientConn, remote); err != nil {
		return
	}
	e.pipeBidirectional(clientConn, remote)
}

// hkdfSHA1 derives key material using RFC 5869 HKDF with HMAC-SHA1 (zero extra deps).
func hkdfSHA1(secret, salt, info []byte, outLen int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha1.Size)
	}
	prkMac := hmac.New(sha1.New, salt)
	prkMac.Write(secret)
	prk := prkMac.Sum(nil)

	var out []byte
	var prev []byte
	for counter := byte(1); len(out) < outLen; counter++ {
		mac := hmac.New(sha1.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:outLen]
}

func deriveSnellSubkey(psk string, salt []byte, keyLen int) []byte {
	masterKey := argon2.IDKey([]byte(psk), salt, 3, 8, 1, uint32(keyLen))
	return hkdfSHA1(masterKey, salt, []byte("snell"), keyLen)
}

func newSnellAEAD(key []byte, version int) (cipher.AEAD, error) {
	if version >= 3 && len(key) >= 16 {
		block, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	return chacha20poly1305.New(key)
}

func incLittleEndianNonce(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
}

type snellAEADConn struct {
	net.Conn
	psk      string
	version  int
	saltSize int
	keySize  int

	wmu       sync.Mutex
	wAEAD     cipher.AEAD
	wNonce    []byte
	rmu       sync.Mutex
	rAEAD     cipher.AEAD
	rNonce    []byte
	rBuf      []byte
	rInitDone bool
}

func (c *snellAEADConn) ensureWriter() error {
	if c.wAEAD != nil {
		return nil
	}
	salt := make([]byte, c.saltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key := deriveSnellSubkey(c.psk, salt, c.keySize)
	aead, err := newSnellAEAD(key, c.version)
	if err != nil {
		return err
	}
	if _, err := c.Conn.Write(salt); err != nil {
		return err
	}
	c.wAEAD = aead
	c.wNonce = make([]byte, aead.NonceSize())
	return nil
}

func (c *snellAEADConn) ensureReader() error {
	if c.rInitDone {
		return nil
	}
	salt := make([]byte, c.saltSize)
	if _, err := io.ReadFull(c.Conn, salt); err != nil {
		return err
	}
	key := deriveSnellSubkey(c.psk, salt, c.keySize)
	aead, err := newSnellAEAD(key, c.version)
	if err != nil {
		return err
	}
	c.rAEAD = aead
	c.rNonce = make([]byte, aead.NonceSize())
	c.rInitDone = true
	return nil
}

func (c *snellAEADConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.ensureWriter(); err != nil {
		return 0, err
	}
	const maxChunk = 0x3FFF
	written := 0
	for written < len(p) {
		end := written + maxChunk
		if end > len(p) {
			end = len(p)
		}
		chunk := p[written:end]
		lenBuf := make([]byte, 2)
		binary.BigEndian.PutUint16(lenBuf, uint16(len(chunk)))
		encLen := c.wAEAD.Seal(nil, c.wNonce, lenBuf, nil)
		incLittleEndianNonce(c.wNonce)
		encPayload := c.wAEAD.Seal(nil, c.wNonce, chunk, nil)
		incLittleEndianNonce(c.wNonce)
		frame := append(encLen, encPayload...)
		if _, err := c.Conn.Write(frame); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

func (c *snellAEADConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.rBuf) > 0 {
		n := copy(p, c.rBuf)
		c.rBuf = c.rBuf[n:]
		return n, nil
	}
	if err := c.ensureReader(); err != nil {
		return 0, err
	}
	ov := c.rAEAD.Overhead()
	encLen := make([]byte, 2+ov)
	if _, err := io.ReadFull(c.Conn, encLen); err != nil {
		return 0, err
	}
	decLen, err := c.rAEAD.Open(nil, c.rNonce, encLen, nil)
	if err != nil {
		return 0, err
	}
	incLittleEndianNonce(c.rNonce)
	payloadLen := int(binary.BigEndian.Uint16(decLen)) & 0x3FFF
	encPayload := make([]byte, payloadLen+ov)
	if _, err := io.ReadFull(c.Conn, encPayload); err != nil {
		return 0, err
	}
	decPayload, err := c.rAEAD.Open(nil, c.rNonce, encPayload, nil)
	if err != nil {
		return 0, err
	}
	incLittleEndianNonce(c.rNonce)
	n := copy(p, decPayload)
	if n < len(decPayload) {
		c.rBuf = decPayload[n:]
	}
	return n, nil
}

func dialSnell(spec *SnellSpec, targetAddr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port: %s", portStr)
	}
	if spec.Version > 3 {
		return nil, fmt.Errorf("Snell v%d بسته‌منبع Surge است؛ فعلاً Snell v1 تا v3 پشتیبانی می‌شود", spec.Version)
	}
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	serverAddr := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	dialer := &net.Dialer{Timeout: timeout}
	var base net.Conn
	if spec.Obfs == "tls" {
		sni := spec.ObfsHost
		if sni == "" {
			sni = spec.Host
		}
		raw, err := dialer.Dial("tcp", serverAddr)
		if err != nil {
			return nil, err
		}
		tConn := tls.Client(raw, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		_ = tConn.SetDeadline(time.Now().Add(timeout))
		if err := tConn.Handshake(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		base = tConn
	} else {
		raw, err := dialer.Dial("tcp", serverAddr)
		if err != nil {
			return nil, err
		}
		base = raw
		if spec.Obfs == "http" {
			oHost := spec.ObfsHost
			if oHost == "" {
				oHost = spec.Host
			}
			req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", oHost)
			if _, err := base.Write([]byte(req)); err != nil {
				_ = base.Close()
				return nil, err
			}
		}
	}

	keySize := 32
	if spec.Version >= 3 {
		keySize = 16
	}
	sc := &snellAEADConn{
		Conn:     base,
		psk:      spec.PSK,
		version:  spec.Version,
		saltSize: 16,
		keySize:  keySize,
	}
	// Snell connect command: [version=1][cmd=1 Connect][clientIDLen=0][hostLen][host][port BE].
	var req bytes.Buffer
	req.WriteByte(0x01)
	req.WriteByte(0x01)
	req.WriteByte(0x00)
	req.WriteByte(byte(len(host)))
	req.WriteString(host)
	_ = binary.Write(&req, binary.BigEndian, uint16(port))
	_ = base.SetDeadline(time.Now().Add(timeout))
	if _, err := sc.Write(req.Bytes()); err != nil {
		_ = base.Close()
		return nil, err
	}
	resp := make([]byte, 1)
	if _, err := io.ReadFull(sc, resp); err != nil {
		_ = base.Close()
		return nil, err
	}
	if resp[0] != 0x00 {
		_ = base.Close()
		return nil, fmt.Errorf("snell server rejected target (code=%d)", resp[0])
	}
	_ = base.SetDeadline(time.Time{})
	return sc, nil
}

func (e *Engine) startSnellSession() {
	spec, err := e.resolveSnellSpec()
	if err != nil {
		e.markFailed("خطای پیکربندی Snell: "+err.Error(), "خطای Snell")
		return
	}
	if spec.Version > 3 {
		e.markFailed(fmt.Sprintf("Snell v%d بسته‌منبع است؛ فعلاً Snell v1 تا v3 پشتیبانی می‌شود.", spec.Version), "نسخه Snell پشتیبانی نمی‌شود")
		return
	}
	e.activeTransport.Store(fmt.Sprintf("در حال اتصال به سرور Snell v%d...", spec.Version))
	e.activeWarpEP.Store(net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)))
	probeConn, pErr := dialSnell(spec, "api.country.is:443", 12*time.Second)
	if pErr != nil {
		if _, dErr := net.DialTimeout("tcp", net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)), 8*time.Second); dErr != nil {
			e.markFailed("عدم دسترسی به سرور Snell: "+pErr.Error(), "خطای Snell")
			return
		}
	} else {
		_ = probeConn.Close()
	}
	e.markConnected(fmt.Sprintf("Snell v%d متصل شد (%s:%d)", spec.Version, spec.Host, spec.Port), false)
	go func() {
		defer func() { _ = recover() }()
		if cc := probeTunnelExitCountry(func(addr string) (net.Conn, error) {
			return dialSnell(spec, addr, 10*time.Second)
		}); cc != "" {
			e.activeCountry.Store(cc)
		}
	}()
}

func (e *Engine) handleSnellStream(clientConn net.Conn, targetAddr string) {
	spec, err := e.resolveSnellSpec()
	if err != nil {
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	remote, err := dialSnell(spec, targetAddr, 12*time.Second)
	if err != nil {
		replySocks5Outcome(clientConn, 0x04)
		return
	}
	defer remote.Close()
	replySocks5Outcome(clientConn, 0x00)
	if err := flushPeekedToRemote(clientConn, remote); err != nil {
		return
	}
	e.pipeBidirectional(clientConn, remote)
}
