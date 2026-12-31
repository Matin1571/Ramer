package transport

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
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

	anyTlsMaxChunkSize = 16384
	snellMaxChunkSize  = 0x3FFF
)

var (
	sharedAnyTlsSessionCache = tls.NewLRUClientSessionCache(128)
	sharedSnellSessionCache  = tls.NewLRUClientSessionCache(128)

	anyTlsFramePool = sync.Pool{
		New: func() any {
			b := make([]byte, 7+anyTlsMaxChunkSize)
			return &b
		},
	}
	snellFramePool = sync.Pool{
		New: func() any {
			b := make([]byte, 2+16+snellMaxChunkSize+16)
			return &b
		},
	}

	anyTlsPoolMu sync.Mutex
	anyTlsPool   = make(map[string]*anyTlsMuxSession)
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

// SnellSpec holds parsed Snell (v1-v5) connection parameters.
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
	return strings.EqualFold(strings.TrimSpace(mode), "anytls")
}

func isSnellEngineMode(mode string) bool {
	return strings.EqualFold(strings.TrimSpace(mode), "snell")
}

func tuneTCPConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}

func closeAllAnyTlsPoolSessions() {
	anyTlsPoolMu.Lock()
	sessions := make([]*anyTlsMuxSession, 0, len(anyTlsPool))
	for k, s := range anyTlsPool {
		sessions = append(sessions, s)
		delete(anyTlsPool, k)
	}
	anyTlsPoolMu.Unlock()
	for _, s := range sessions {
		if s != nil {
			s.closeWithError(net.ErrClosed)
		}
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
	if obfs == "none" || obfs == "off" {
		obfs = ""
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

func resolveAnyTlsSpecFromProfile(prof ClientProfile) (*AnyTlsSpec, error) {
	if raw := strings.TrimSpace(prof.AnyTlsURI); raw != "" {
		return ParseAnyTlsURI(raw)
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(prof.Endpoint))
	if err != nil || host == "" {
		return nil, errors.New("invalid AnyTLS server address")
	}
	port, pErr := strconv.Atoi(portStr)
	if pErr != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid AnyTLS server port")
	}
	if strings.TrimSpace(prof.AnyTlsPassword) == "" {
		return nil, errors.New("AnyTLS password is empty")
	}
	sni := strings.TrimSpace(prof.Sni)
	if sni == "" {
		sni = host
	}
	var alpn []string
	if rawAlpn := strings.TrimSpace(prof.AnyTlsALPN); rawAlpn != "" {
		for _, p := range strings.Split(rawAlpn, ",") {
			if t := strings.TrimSpace(p); t != "" {
				alpn = append(alpn, t)
			}
		}
	}
	return &AnyTlsSpec{
		Host:     host,
		Port:     port,
		Password: prof.AnyTlsPassword,
		SNI:      sni,
		ALPN:     alpn,
		Insecure: prof.AnyTlsInsecure,
		Tag:      "AnyTLS " + host,
	}, nil
}

func resolveSnellSpecFromProfile(prof ClientProfile) (*SnellSpec, error) {
	if raw := strings.TrimSpace(prof.SnellURI); raw != "" {
		return ParseSnellURI(raw)
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(prof.Endpoint))
	if err != nil || host == "" {
		return nil, errors.New("invalid Snell server address")
	}
	port, pErr := strconv.Atoi(portStr)
	if pErr != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid Snell server port")
	}
	if strings.TrimSpace(prof.SnellPSK) == "" {
		return nil, errors.New("Snell PSK is empty")
	}
	ver := prof.SnellVersion
	if ver < 1 || ver > 5 {
		ver = 3
	}
	obfs := strings.ToLower(strings.TrimSpace(prof.SnellObfs))
	if obfs == "none" || obfs == "off" {
		obfs = ""
	}
	return &SnellSpec{
		Host:     host,
		Port:     port,
		PSK:      prof.SnellPSK,
		Version:  ver,
		Obfs:     obfs,
		ObfsHost: strings.TrimSpace(prof.SnellObfsHost),
		Tag:      "Snell " + host,
	}, nil
}

func (e *Engine) resolveAnyTlsSpec() (*AnyTlsSpec, error) {
	return resolveAnyTlsSpecFromProfile(e.profile)
}

func (e *Engine) resolveSnellSpec() (*SnellSpec, error) {
	return resolveSnellSpecFromProfile(e.profile)
}

func encodeAnyTlsFrameInto(dst []byte, cmd byte, sid uint32, payload []byte) []byte {
	need := 7 + len(payload)
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	dst[0] = cmd
	binary.BigEndian.PutUint32(dst[1:5], sid)
	binary.BigEndian.PutUint16(dst[5:7], uint16(len(payload)))
	if len(payload) > 0 {
		copy(dst[7:], payload)
	}
	return dst
}

// writeAnyTlsFrame emits header + payload in a single coalesced TLS write using a pooled buffer.
func writeAnyTlsFrame(w io.Writer, cmd byte, sid uint32, payload []byte) error {
	need := 7 + len(payload)
	if need <= 7+anyTlsMaxChunkSize {
		bp := anyTlsFramePool.Get().(*[]byte)
		buf := encodeAnyTlsFrameInto(*bp, cmd, sid, payload)
		_, err := w.Write(buf)
		*bp = buf[:cap(buf)]
		anyTlsFramePool.Put(bp)
		return err
	}
	buf := encodeAnyTlsFrameInto(make([]byte, need), cmd, sid, payload)
	_, err := w.Write(buf)
	return err
}

func readAnyTlsFrame(r io.Reader) (cmd byte, sid uint32, payload []byte, err error) {
	var hdr [7]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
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

func anyTlsPoolKey(spec *AnyTlsSpec) string {
	pwHash := sha256.Sum256([]byte(spec.Password))
	return fmt.Sprintf("%s|%d|%s|%s|%t|%x", spec.Host, spec.Port, spec.SNI, strings.Join(spec.ALPN, ","), spec.Insecure, pwHash[:8])
}

func buildAnyTlsInitPacket(password string, firstSid uint32, targetAddrBytes []byte) []byte {
	pwHash := sha256.Sum256([]byte(password))
	var padLenByte [1]byte
	_, _ = rand.Read(padLenByte[:])
	padLen := 16 + int(padLenByte[0]%32)
	padBytes := make([]byte, padLen)
	_, _ = rand.Read(padBytes)

	settings := []byte("v=2\nclient=ramer\npadding-md5=0")
	var pkt bytes.Buffer
	pkt.Grow(32 + 2 + padLen + (7 + len(settings)) + 7 + (7 + len(targetAddrBytes)))
	pkt.Write(pwHash[:])
	_ = binary.Write(&pkt, binary.BigEndian, uint16(padLen))
	pkt.Write(padBytes)

	var hdr [7]byte
	writeFrame := func(cmd byte, sid uint32, payload []byte) {
		hdr[0] = cmd
		binary.BigEndian.PutUint32(hdr[1:5], sid)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(len(payload)))
		pkt.Write(hdr[:])
		if len(payload) > 0 {
			pkt.Write(payload)
		}
	}
	writeFrame(anyTlsCmdSettings, 0, settings)
	if firstSid > 0 && len(targetAddrBytes) > 0 {
		writeFrame(anyTlsCmdSYN, firstSid, nil)
		writeFrame(anyTlsCmdPSH, firstSid, targetAddrBytes)
	}
	return pkt.Bytes()
}

// anyTlsMuxSession multiplexes many streams over one authenticated TLS connection,
// eliminating repeated TLS handshakes (major fix for heat, battery drain, and app lag).
type anyTlsMuxSession struct {
	key     string
	conn    net.Conn
	br      *bufio.Reader
	wmu     sync.Mutex
	mu      sync.Mutex
	nextSid uint32
	streams map[uint32]*anyTlsMuxStream
	closed  atomic.Bool
	closeCh chan struct{}
	lastUse atomic.Int64
}

type anyTlsMuxStream struct {
	sess    *anyTlsMuxSession
	sid     uint32
	dataCh  chan []byte
	doneCh  chan struct{}
	closeMu sync.Once
	rbuf    []byte
	errMu   sync.Mutex
	readErr error
	closed  atomic.Bool
}

func newAnyTlsMuxSession(key string, spec *AnyTlsSpec, timeout time.Duration, firstTargetBytes []byte) (*anyTlsMuxSession, *anyTlsMuxStream, error) {
	serverAddr := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	raw, err := dialer.Dial("tcp", serverAddr)
	if err != nil {
		return nil, nil, err
	}
	tuneTCPConn(raw)
	tlsCfg := &tls.Config{
		ServerName:         spec.SNI,
		InsecureSkipVerify: spec.Insecure,
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: sharedAnyTlsSessionCache,
	}
	if len(spec.ALPN) > 0 {
		tlsCfg.NextProtos = spec.ALPN
	}
	tConn := tls.Client(raw, tlsCfg)
	_ = tConn.SetDeadline(time.Now().Add(timeout))
	if err := tConn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, nil, err
	}

	var firstSid uint32 = 1
	initPkt := buildAnyTlsInitPacket(spec.Password, firstSid, firstTargetBytes)
	if _, err := tConn.Write(initPkt); err != nil {
		_ = tConn.Close()
		return nil, nil, err
	}
	_ = tConn.SetDeadline(time.Time{})

	sess := &anyTlsMuxSession{
		key:     key,
		conn:    tConn,
		br:      bufio.NewReaderSize(tConn, 32*1024),
		nextSid: firstSid + 1,
		streams: make(map[uint32]*anyTlsMuxStream),
		closeCh: make(chan struct{}),
	}
	sess.lastUse.Store(time.Now().Unix())
	firstStream := &anyTlsMuxStream{
		sess:   sess,
		sid:    firstSid,
		dataCh: make(chan []byte, 64),
		doneCh: make(chan struct{}),
	}
	sess.streams[firstSid] = firstStream
	go sess.recvLoop()
	return sess, firstStream, nil
}

func (s *anyTlsMuxSession) isAlive() bool {
	if s.closed.Load() {
		return false
	}
	if time.Since(time.Unix(s.lastUse.Load(), 0)) > 90*time.Second {
		return false
	}
	return true
}

func (s *anyTlsMuxSession) closeWithError(err error) {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	close(s.closeCh)
	_ = s.conn.Close()

	anyTlsPoolMu.Lock()
	if cur, ok := anyTlsPool[s.key]; ok && cur == s {
		delete(anyTlsPool, s.key)
	}
	anyTlsPoolMu.Unlock()

	s.mu.Lock()
	streams := make([]*anyTlsMuxStream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.streams = make(map[uint32]*anyTlsMuxStream)
	s.mu.Unlock()

	for _, st := range streams {
		st.finish(err)
	}
}

func (s *anyTlsMuxSession) recvLoop() {
	for {
		cmd, sid, payload, err := readAnyTlsFrame(s.br)
		if err != nil {
			s.closeWithError(err)
			return
		}
		s.lastUse.Store(time.Now().Unix())
		switch cmd {
		case anyTlsCmdPSH:
			if len(payload) == 0 {
				continue
			}
			s.mu.Lock()
			st := s.streams[sid]
			s.mu.Unlock()
			if st != nil && !st.closed.Load() {
				select {
				case st.dataCh <- payload:
				case <-st.doneCh:
				case <-s.closeCh:
					return
				}
			}
		case anyTlsCmdFIN:
			s.mu.Lock()
			st := s.streams[sid]
			delete(s.streams, sid)
			s.mu.Unlock()
			if st != nil {
				st.finish(io.EOF)
			}
		case anyTlsCmdAlert:
			s.closeWithError(fmt.Errorf("anytls server alert: %s", string(payload)))
			return
		case anyTlsCmdHeartRequest:
			s.wmu.Lock()
			_ = writeAnyTlsFrame(s.conn, anyTlsCmdHeartResponse, sid, nil)
			s.wmu.Unlock()
		case anyTlsCmdWaste, anyTlsCmdUpdatePaddingScheme, anyTlsCmdServerSettings, anyTlsCmdSYNACK:
			continue
		}
	}
}

func (s *anyTlsMuxSession) openStream(targetAddrBytes []byte) (*anyTlsMuxStream, error) {
	if s.closed.Load() {
		return nil, net.ErrClosed
	}
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	sid := s.nextSid
	s.nextSid++
	if sid == 0 {
		sid = 1
		s.nextSid = 2
	}
	st := &anyTlsMuxStream{
		sess:   s,
		sid:    sid,
		dataCh: make(chan []byte, 64),
		doneCh: make(chan struct{}),
	}
	s.streams[sid] = st
	s.mu.Unlock()

	var pkt bytes.Buffer
	pkt.Grow(14 + len(targetAddrBytes))
	var hdr [7]byte
	hdr[0] = anyTlsCmdSYN
	binary.BigEndian.PutUint32(hdr[1:5], sid)
	binary.BigEndian.PutUint16(hdr[5:7], 0)
	pkt.Write(hdr[:])
	hdr[0] = anyTlsCmdPSH
	binary.BigEndian.PutUint32(hdr[1:5], sid)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(targetAddrBytes)))
	pkt.Write(hdr[:])
	pkt.Write(targetAddrBytes)

	s.wmu.Lock()
	_, err := s.conn.Write(pkt.Bytes())
	s.wmu.Unlock()
	if err != nil {
		s.mu.Lock()
		delete(s.streams, sid)
		s.mu.Unlock()
		s.closeWithError(err)
		return nil, err
	}
	s.lastUse.Store(time.Now().Unix())
	return st, nil
}

func (st *anyTlsMuxStream) finish(err error) {
	st.closeMu.Do(func() {
		st.errMu.Lock()
		if st.readErr == nil {
			if err == nil {
				st.readErr = io.EOF
			} else {
				st.readErr = err
			}
		}
		st.errMu.Unlock()
		close(st.doneCh)
	})
}

func (st *anyTlsMuxStream) Read(p []byte) (int, error) {
	if len(st.rbuf) > 0 {
		n := copy(p, st.rbuf)
		st.rbuf = st.rbuf[n:]
		return n, nil
	}
	select {
	case chunk := <-st.dataCh:
		n := copy(p, chunk)
		if n < len(chunk) {
			st.rbuf = chunk[n:]
		}
		return n, nil
	case <-st.doneCh:
		// Drain any buffered payload received before FIN.
		select {
		case chunk := <-st.dataCh:
			n := copy(p, chunk)
			if n < len(chunk) {
				st.rbuf = chunk[n:]
			}
			return n, nil
		default:
			st.errMu.Lock()
			err := st.readErr
			st.errMu.Unlock()
			if err == nil {
				err = io.EOF
			}
			return 0, err
		}
	}
}

func (st *anyTlsMuxStream) Write(p []byte) (int, error) {
	if st.closed.Load() || st.sess.closed.Load() {
		return 0, net.ErrClosed
	}
	written := 0
	for written < len(p) {
		end := written + anyTlsMaxChunkSize
		if end > len(p) {
			end = len(p)
		}
		st.sess.wmu.Lock()
		err := writeAnyTlsFrame(st.sess.conn, anyTlsCmdPSH, st.sid, p[written:end])
		st.sess.wmu.Unlock()
		if err != nil {
			st.sess.closeWithError(err)
			return written, err
		}
		st.sess.lastUse.Store(time.Now().Unix())
		written = end
	}
	return written, nil
}

func (st *anyTlsMuxStream) Close() error {
	if st.closed.CompareAndSwap(false, true) {
		st.sess.mu.Lock()
		delete(st.sess.streams, st.sid)
		st.sess.mu.Unlock()
		if !st.sess.closed.Load() {
			st.sess.wmu.Lock()
			_ = writeAnyTlsFrame(st.sess.conn, anyTlsCmdFIN, st.sid, nil)
			st.sess.wmu.Unlock()
		}
		st.finish(io.EOF)
	}
	return nil
}

func (st *anyTlsMuxStream) CloseWrite() error {
	if st.sess.closed.Load() {
		return net.ErrClosed
	}
	st.sess.wmu.Lock()
	err := writeAnyTlsFrame(st.sess.conn, anyTlsCmdFIN, st.sid, nil)
	st.sess.wmu.Unlock()
	return err
}

func (st *anyTlsMuxStream) LocalAddr() net.Addr                { return st.sess.conn.LocalAddr() }
func (st *anyTlsMuxStream) RemoteAddr() net.Addr               { return st.sess.conn.RemoteAddr() }
func (st *anyTlsMuxStream) SetDeadline(t time.Time) error      { return nil }
func (st *anyTlsMuxStream) SetReadDeadline(t time.Time) error  { return nil }
func (st *anyTlsMuxStream) SetWriteDeadline(t time.Time) error { return nil }

func dialAnyTLS(spec *AnyTlsSpec, targetAddr string, timeout time.Duration) (net.Conn, error) {
	return dialAnyTLSMux(spec, targetAddr, timeout, true)
}

func dialAnyTLSMux(spec *AnyTlsSpec, targetAddr string, timeout time.Duration, usePool bool) (net.Conn, error) {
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
	var addrBuf bytes.Buffer
	writeSocksAddr(&addrBuf, host, port)
	addrBytes := addrBuf.Bytes()

	key := anyTlsPoolKey(spec)
	if usePool {
		anyTlsPoolMu.Lock()
		existing := anyTlsPool[key]
		anyTlsPoolMu.Unlock()
		if existing != nil && existing.isAlive() {
			if st, oErr := existing.openStream(addrBytes); oErr == nil {
				return st, nil
			}
			existing.closeWithError(net.ErrClosed)
		}
	}

	sess, firstStream, err := newAnyTlsMuxSession(key, spec, timeout, addrBytes)
	if err != nil {
		return nil, err
	}
	if usePool {
		anyTlsPoolMu.Lock()
		prev := anyTlsPool[key]
		anyTlsPool[key] = sess
		anyTlsPoolMu.Unlock()
		if prev != nil && prev != sess && prev.closed.Load() {
			_ = prev.conn.Close()
		}
	} else {
		// Dedicated non-pooled probe stream: close session when stream closes.
		return &anyTlsOwnedConn{anyTlsMuxStream: firstStream, sess: sess}, nil
	}
	return firstStream, nil
}

type anyTlsOwnedConn struct {
	*anyTlsMuxStream
	sess *anyTlsMuxSession
}

func (c *anyTlsOwnedConn) Close() error {
	err := c.anyTlsMuxStream.Close()
	c.sess.closeWithError(io.EOF)
	return err
}

func (c *anyTlsOwnedConn) SetDeadline(t time.Time) error      { return c.sess.conn.SetDeadline(t) }
func (c *anyTlsOwnedConn) SetReadDeadline(t time.Time) error  { return c.sess.conn.SetReadDeadline(t) }
func (c *anyTlsOwnedConn) SetWriteDeadline(t time.Time) error { return c.sess.conn.SetWriteDeadline(t) }

func (e *Engine) startAnyTlsSession() {
	spec, err := e.resolveAnyTlsSpec()
	if err != nil {
		e.markFailed("AnyTLS config error: "+err.Error(), "AnyTLS error")
		return
	}
	e.activeTransport.Store("Connecting to AnyTLS server...")
	e.activeWarpEP.Store(net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)))
	probeConn, pErr := dialAnyTLS(spec, "api.country.is:443", 12*time.Second)
	if pErr != nil {
		if _, dErr := net.DialTimeout("tcp", net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)), 8*time.Second); dErr != nil {
			e.markFailed("AnyTLS unreachable: "+pErr.Error(), "AnyTLS error")
			return
		}
	} else {
		_ = probeConn.Close()
	}
	e.markConnected(fmt.Sprintf("AnyTLS connected (%s:%d)", spec.Host, spec.Port), false)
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

const (
	snellReqVersion     byte = 0x01
	snellCmdPing        byte = 0x00
	snellCmdConnect     byte = 0x01
	snellCmdConnectV2   byte = 0x05
	snellCmdUDP         byte = 0x06
	snellRespTunnel     byte = 0x00
	snellRespPong       byte = 0x01
	snellRespError      byte = 0x02
	snellV4FrameType    byte = 0x04
	snellV4HeaderLen         = 7
	snellMaxChunkV4          = 0x3FFF
	snellSaltSize            = 16
	snellAESKeySize          = 16
	snellChaChaKeySize       = 32
)

// deriveSnellKey matches SagerNet/sing-snell, missuo/opensnell, and official Surge snell-server:
// Argon2id(psk, salt, t=3, m=8 KiB, p=1, keyLen=32) directly — NO extra HKDF-SHA1!
//   - Snell v1 & v2 (ChaCha20-Poly1305): full 32 bytes
//   - Snell v3, v4 & v5 (AES-128-GCM):   first 16 bytes
func deriveSnellKey(psk string, salt []byte, version int) []byte {
	master := argon2.IDKey([]byte(psk), salt, 3, 8, 1, snellChaChaKeySize)
	if version >= 3 {
		return master[:snellAESKeySize]
	}
	return master
}

// deriveSnellSubkey is retained as an alias for compatibility with tests/helpers.
func deriveSnellSubkey(psk string, salt []byte, keyLen int) []byte {
	master := argon2.IDKey([]byte(psk), salt, 3, 8, 1, snellChaChaKeySize)
	if keyLen > 0 && keyLen <= len(master) {
		return master[:keyLen]
	}
	return master
}

func newSnellAEAD(key []byte, version int) (cipher.AEAD, error) {
	if version >= 3 {
		if len(key) < snellAESKeySize {
			return nil, fmt.Errorf("snell v%d key too short: %d", version, len(key))
		}
		block, err := aes.NewCipher(key[:snellAESKeySize])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	if len(key) < snellChaChaKeySize {
		return nil, fmt.Errorf("snell v%d key too short: %d", version, len(key))
	}
	return chacha20poly1305.New(key[:snellChaChaKeySize])
}

func incLittleEndianNonce(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
}

// swapSnellPadding interleaves even-indexed padding bytes with the leading bytes of the
// payload ciphertext (self-inverse involution, identical for encode and decode in Snell v4/v5).
func swapSnellPadding(padding, payloadCT []byte) {
	limit := len(padding)
	if len(payloadCT) < limit {
		limit = len(payloadCT)
	}
	for i := 0; i < limit; i += 2 {
		padding[i], payloadCT[i] = payloadCT[i], padding[i]
	}
}

// buildSnellHttpObfsRequest constructs a standard HTTP/1.1 WebSocket upgrade obfuscation request.
func buildSnellHttpObfsRequest(oHost string) string {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	// Lightweight deterministic-safe base64 encoding without extra import
	const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var wsKey [24]byte
	for i, j := 0, 0; i < 15; i, j = i+3, j+4 {
		v := uint32(nonce[i])<<16 | uint32(nonce[i+1])<<8 | uint32(nonce[i+2])
		wsKey[j] = b64[(v>>18)&0x3F]
		wsKey[j+1] = b64[(v>>12)&0x3F]
		wsKey[j+2] = b64[(v>>6)&0x3F]
		wsKey[j+3] = b64[v&0x3F]
	}
	v := uint32(nonce[15]) << 16
	wsKey[20] = b64[(v>>18)&0x3F]
	wsKey[21] = b64[(v>>12)&0x3F]
	wsKey[22] = '='
	wsKey[23] = '='
	return fmt.Sprintf(
		"GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.7.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		oHost, string(wsKey[:]),
	)
}

// drainSnellHttpObfsResponse reads and discards the HTTP Upgrade response header ending with \r\n\r\n,
// returning the bufio.Reader so any subsequent AEAD salt bytes already buffered are never lost.
func drainSnellHttpObfsResponse(r io.Reader) (*bufio.Reader, error) {
	br := bufio.NewReaderSize(r, 4096)
	var prev [4]byte
	for i := 0; i < 16384; i++ {
		b, err := br.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("snell obfs=http response error: %w", err)
		}
		prev[0], prev[1], prev[2], prev[3] = prev[1], prev[2], prev[3], b
		if prev[0] == '\r' && prev[1] == '\n' && prev[2] == '\r' && prev[3] == '\n' {
			return br, nil
		}
	}
	return nil, errors.New("snell obfs=http header too large")
}

type snellAEADConn struct {
	net.Conn
	r        io.Reader
	psk      string
	version  int
	saltSize int
	keySize  int
	useV4    bool

	wmu       sync.Mutex
	wAEAD     cipher.AEAD
	wNonce    []byte
	wFirst    bool
	rmu       sync.Mutex
	rAEAD     cipher.AEAD
	rNonce    []byte
	rBuf      []byte
	rInitDone bool
}

func (c *snellAEADConn) reader() io.Reader {
	if c.r != nil {
		return c.r
	}
	return c.Conn
}

func (c *snellAEADConn) ensureWriter() error {
	if c.wAEAD != nil {
		return nil
	}
	salt := make([]byte, c.saltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key := deriveSnellKey(c.psk, salt, c.version)
	aead, err := newSnellAEAD(key, c.version)
	if err != nil {
		return err
	}
	if _, err := c.Conn.Write(salt); err != nil {
		return err
	}
	c.wAEAD = aead
	c.wNonce = make([]byte, aead.NonceSize())
	c.wFirst = true
	return nil
}

func (c *snellAEADConn) ensureReader() error {
	if c.rInitDone {
		return nil
	}
	salt := make([]byte, c.saltSize)
	if _, err := io.ReadFull(c.reader(), salt); err != nil {
		return err
	}
	key := deriveSnellKey(c.psk, salt, c.version)
	aead, err := newSnellAEAD(key, c.version)
	if err != nil {
		return err
	}
	c.rAEAD = aead
	c.rNonce = make([]byte, aead.NonceSize())
	c.rInitDone = true
	return nil
}

func (c *snellAEADConn) writeV4Frame(chunk []byte) error {
	ov := c.wAEAD.Overhead()
	// Light random padding on the opening handshake frame to match Surge v4/v5 wire shape.
	padLen := 0
	if c.wFirst && len(chunk) < 512 {
		var pb [1]byte
		_, _ = rand.Read(pb[:])
		padLen = 8 + int(pb[0]%24)
		c.wFirst = false
	} else {
		c.wFirst = false
	}

	var hdr [snellV4HeaderLen]byte
	hdr[0] = snellV4FrameType
	hdr[1] = 0x00
	hdr[2] = 0x00
	binary.BigEndian.PutUint16(hdr[3:5], uint16(padLen))
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(chunk)))

	hdrCTLen := snellV4HeaderLen + ov
	payCTLen := len(chunk) + ov
	totalLen := hdrCTLen + padLen + payCTLen

	bp := snellFramePool.Get().(*[]byte)
	buf := *bp
	if cap(buf) < totalLen {
		buf = make([]byte, totalLen)
	}
	frame := buf[:totalLen]

	// 1) Seal 7-byte header with nonce N
	c.wAEAD.Seal(frame[:0], c.wNonce, hdr[:], nil)
	incLittleEndianNonce(c.wNonce)

	// 2) Fill optional padding region
	padSlice := frame[hdrCTLen : hdrCTLen+padLen]
	if padLen > 0 {
		_, _ = rand.Read(padSlice)
	}

	// 3) Seal payload with nonce N+1
	paySlice := frame[hdrCTLen+padLen : totalLen]
	c.wAEAD.Seal(paySlice[:0], c.wNonce, chunk, nil)
	incLittleEndianNonce(c.wNonce)

	// 4) Interleave even-indexed padding bytes with leading payload ciphertext bytes
	if padLen > 0 {
		swapSnellPadding(padSlice, paySlice)
	}

	_, err := c.Conn.Write(frame)
	*bp = buf[:cap(buf)]
	snellFramePool.Put(bp)
	return err
}

func (c *snellAEADConn) readV4Frame() ([]byte, error) {
	r := c.reader()
	ov := c.rAEAD.Overhead()

	encHdr := make([]byte, snellV4HeaderLen+ov)
	if _, err := io.ReadFull(r, encHdr); err != nil {
		return nil, err
	}
	decHdr, err := c.rAEAD.Open(encHdr[:0], c.rNonce, encHdr, nil)
	if err != nil {
		return nil, fmt.Errorf("snell v%d header decrypt failed: %w", c.version, err)
	}
	incLittleEndianNonce(c.rNonce)

	if len(decHdr) != snellV4HeaderLen || decHdr[0] != snellV4FrameType {
		return nil, fmt.Errorf("snell v%d invalid frame header type=0x%02x", c.version, decHdr[0])
	}
	padLen := int(binary.BigEndian.Uint16(decHdr[3:5]))
	payloadLen := int(binary.BigEndian.Uint16(decHdr[5:7]))
	if payloadLen > snellMaxChunkV4 {
		return nil, fmt.Errorf("snell v%d payload length too large: %d", c.version, payloadLen)
	}

	payCTLen := payloadLen + ov
	body := make([]byte, padLen+payCTLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	padSlice := body[:padLen]
	paySlice := body[padLen:]
	if padLen > 0 {
		swapSnellPadding(padSlice, paySlice)
	}

	decPayload, err := c.rAEAD.Open(paySlice[:0], c.rNonce, paySlice, nil)
	if err != nil {
		return nil, fmt.Errorf("snell v%d payload decrypt failed: %w", c.version, err)
	}
	incLittleEndianNonce(c.rNonce)
	return decPayload, nil
}

func (c *snellAEADConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.ensureWriter(); err != nil {
		return 0, err
	}
	if c.useV4 {
		written := 0
		for written < len(p) {
			end := written + snellMaxChunkV4
			if end > len(p) {
				end = len(p)
			}
			if err := c.writeV4Frame(p[written:end]); err != nil {
				return written, err
			}
			written = end
		}
		return written, nil
	}

	ov := c.wAEAD.Overhead()
	bp := snellFramePool.Get().(*[]byte)
	buf := *bp
	defer func() {
		*bp = buf[:cap(buf)]
		snellFramePool.Put(bp)
	}()

	written := 0
	for written < len(p) {
		end := written + snellMaxChunkSize
		if end > len(p) {
			end = len(p)
		}
		chunk := p[written:end]
		need := (2 + ov) + (len(chunk) + ov)
		if cap(buf) < need {
			buf = make([]byte, need)
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(chunk)))
		frame := buf[:0]
		frame = c.wAEAD.Seal(frame, c.wNonce, lenBuf[:], nil)
		incLittleEndianNonce(c.wNonce)
		frame = c.wAEAD.Seal(frame, c.wNonce, chunk, nil)
		incLittleEndianNonce(c.wNonce)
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
	var decPayload []byte
	var err error
	if c.useV4 {
		decPayload, err = c.readV4Frame()
		if err != nil {
			return 0, err
		}
	} else {
		r := c.reader()
		ov := c.rAEAD.Overhead()
		encLen := make([]byte, 2+ov)
		if _, err = io.ReadFull(r, encLen); err != nil {
			return 0, err
		}
		decLen, err2 := c.rAEAD.Open(encLen[:0], c.rNonce, encLen, nil)
		if err2 != nil {
			return 0, fmt.Errorf("snell v%d length decrypt failed: %w", c.version, err2)
		}
		incLittleEndianNonce(c.rNonce)
		payloadLen := int(binary.BigEndian.Uint16(decLen)) & 0x3FFF
		encPayload := make([]byte, payloadLen+ov)
		if _, err = io.ReadFull(r, encPayload); err != nil {
			return 0, err
		}
		decPayload, err = c.rAEAD.Open(encPayload[:0], c.rNonce, encPayload, nil)
		if err != nil {
			return 0, fmt.Errorf("snell v%d payload decrypt failed: %w", c.version, err)
		}
		incLittleEndianNonce(c.rNonce)
	}
	n := copy(p, decPayload)
	if n < len(decPayload) {
		c.rBuf = append(c.rBuf[:0], decPayload[n:]...)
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
	if spec.Version < 1 || spec.Version > 5 {
		return nil, fmt.Errorf("unsupported Snell version v%d (supported: v1-v5)", spec.Version)
	}
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	serverAddr := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	var base net.Conn
	var reader io.Reader
	if spec.Obfs == "tls" {
		sni := spec.ObfsHost
		if sni == "" {
			sni = spec.Host
		}
		raw, err := dialer.Dial("tcp", serverAddr)
		if err != nil {
			return nil, err
		}
		tuneTCPConn(raw)
		tConn := tls.Client(raw, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: sharedSnellSessionCache,
		})
		_ = tConn.SetDeadline(time.Now().Add(timeout))
		if err := tConn.Handshake(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		base = tConn
		reader = tConn
	} else {
		raw, err := dialer.Dial("tcp", serverAddr)
		if err != nil {
			return nil, err
		}
		tuneTCPConn(raw)
		base = raw
		reader = raw
		if spec.Obfs == "http" {
			oHost := spec.ObfsHost
			if oHost == "" {
				oHost = spec.Host
			}
			_ = base.SetDeadline(time.Now().Add(timeout))
			req := buildSnellHttpObfsRequest(oHost)
			if _, err := base.Write([]byte(req)); err != nil {
				_ = base.Close()
				return nil, err
			}
			drainedReader, dErr := drainSnellHttpObfsResponse(base)
			if dErr != nil {
				_ = base.Close()
				return nil, dErr
			}
			reader = drainedReader
		}
	}

	keySize := snellChaChaKeySize
	if spec.Version >= 3 {
		keySize = snellAESKeySize
	}
	sc := &snellAEADConn{
		Conn:     base,
		r:        reader,
		psk:      spec.PSK,
		version:  spec.Version,
		saltSize: snellSaltSize,
		keySize:  keySize,
		useV4:    spec.Version >= 4,
	}
	// Snell connect command: [version=1][cmd=1 Connect][clientIDLen=0][hostLen][host][port BE].
	var req bytes.Buffer
	req.WriteByte(snellReqVersion)
	req.WriteByte(snellCmdConnect)
	req.WriteByte(0x00)
	req.WriteByte(byte(len(host)))
	req.WriteString(host)
	_ = binary.Write(&req, binary.BigEndian, uint16(port))
	_ = base.SetDeadline(time.Now().Add(timeout))
	if _, err := sc.Write(req.Bytes()); err != nil {
		_ = base.Close()
		return nil, err
	}
	var resp [1]byte
	if _, err := io.ReadFull(sc, resp[:]); err != nil {
		_ = base.Close()
		return nil, err
	}
	if resp[0] == snellRespError {
		// Snell error response frame: [0x02][errCode][msgLen][msg...]
		var errHdr [2]byte
		if _, rErr := io.ReadFull(sc, errHdr[:]); rErr == nil {
			msg := make([]byte, int(errHdr[1]))
			if len(msg) > 0 {
				_, _ = io.ReadFull(sc, msg)
			}
			_ = base.Close()
			return nil, fmt.Errorf("snell server error (%d): %s", errHdr[0], string(msg))
		}
	}
	if resp[0] != snellRespTunnel {
		_ = base.Close()
		return nil, fmt.Errorf("snell server rejected target (code=%d)", resp[0])
	}
	_ = base.SetDeadline(time.Time{})
	return sc, nil
}

func (e *Engine) startSnellSession() {
	spec, err := e.resolveSnellSpec()
	if err != nil {
		e.markFailed("Snell config error: "+err.Error(), "Snell error")
		return
	}
	if spec.Version < 1 || spec.Version > 5 {
		e.markFailed(fmt.Sprintf("Unsupported Snell version v%d (supported: v1-v5).", spec.Version), "Unsupported Snell version")
		return
	}
	e.activeTransport.Store(fmt.Sprintf("Connecting to Snell v%d server...", spec.Version))
	e.activeWarpEP.Store(net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)))
	probeConn, pErr := dialSnell(spec, "cp.cloudflare.com:80", 12*time.Second)
	if pErr != nil {
		probeConn2, pErr2 := dialSnell(spec, "1.1.1.1:443", 10*time.Second)
		if pErr2 != nil {
			e.markFailed("Snell handshake failed: "+pErr2.Error(), "Snell error")
			return
		}
		_ = probeConn2.Close()
	} else {
		_ = probeConn.Close()
	}
	e.markConnected(fmt.Sprintf("Snell v%d connected (%s:%d)", spec.Version, spec.Host, spec.Port), false)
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

func encodeProxyDelayJSON(ok bool, ms, d1, d2, jitter, speedKBps int64, stable bool, errStr string) string {
	type delayResp struct {
		Ok        bool   `json:"ok"`
		DelayMs   int64  `json:"delay_ms"`
		Delay1Ms  int64  `json:"delay1_ms"`
		Delay2Ms  int64  `json:"delay2_ms"`
		JitterMs  int64  `json:"jitter_ms"`
		SpeedKBps int64  `json:"speed_kbps"`
		Stable    bool   `json:"stable"`
		Error     string `json:"error"`
	}
	b, _ := json.Marshal(delayResp{
		Ok:        ok,
		DelayMs:   ms,
		Delay1Ms:  d1,
		Delay2Ms:  d2,
		JitterMs:  jitter,
		SpeedKBps: speedKBps,
		Stable:    stable,
		Error:     errStr,
	})
	return string(b)
}

func probeCustomConnDelayJSON(dialFn func(addr string, timeout time.Duration) (net.Conn, error), stabilityCheck bool, requestedTimeoutMs int64) string {
	timeout := resolveProbeTimeoutMs(requestedTimeoutMs)
	if timeout < 2500*time.Millisecond {
		timeout = 3500 * time.Millisecond
	}
	probeOnce := func() (int64, error) {
		t0 := time.Now()
		conn, err := dialFn("cp.cloudflare.com:80", timeout)
		if err != nil {
			t0 = time.Now()
			conn, err = dialFn("1.1.1.1:443", timeout)
			if err != nil {
				return -1, err
			}
			_ = conn.Close()
			ms := time.Since(t0).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			return ms, nil
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		_, err = conn.Write([]byte("HEAD /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n"))
		if err != nil {
			return -1, err
		}
		var buf [64]byte
		n, rErr := conn.Read(buf[:])
		if n <= 0 && rErr != nil {
			return -1, rErr
		}
		ms := time.Since(t0).Milliseconds()
		if ms < 1 {
			ms = 1
		}
		return ms, nil
	}

	d1, err := probeOnce()
	if err != nil {
		return encodeProxyDelayJSON(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	if !stabilityCheck {
		return encodeProxyDelayJSON(true, d1, d1, -1, 0, 0, true, "")
	}
	d2, err2 := probeOnce()
	if err2 != nil {
		return encodeProxyDelayJSON(true, d1, d1, -1, 0, 0, false, err2.Error())
	}
	jitter := d1 - d2
	if jitter < 0 {
		jitter = -jitter
	}
	avg := (d1 + d2) / 2
	return encodeProxyDelayJSON(true, avg, d1, d2, jitter, 0, true, "")
}

func testAnyTlsDelayJSON(profileJSON string) string {
	var prof ClientProfile
	var meta struct {
		StabilityCheck bool  `json:"stability_check"`
		ProbeTimeoutMs int64 `json:"probe_timeout_ms"`
	}
	_ = json.Unmarshal([]byte(profileJSON), &meta)
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return encodeProxyDelayJSON(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	spec, err := resolveAnyTlsSpecFromProfile(prof)
	if err != nil {
		return encodeProxyDelayJSON(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	return probeCustomConnDelayJSON(func(addr string, timeout time.Duration) (net.Conn, error) {
		return dialAnyTLSMux(spec, addr, timeout, false)
	}, meta.StabilityCheck, meta.ProbeTimeoutMs)
}

func testSnellDelayJSON(profileJSON string) string {
	var prof ClientProfile
	var meta struct {
		StabilityCheck bool  `json:"stability_check"`
		ProbeTimeoutMs int64 `json:"probe_timeout_ms"`
	}
	_ = json.Unmarshal([]byte(profileJSON), &meta)
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return encodeProxyDelayJSON(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	spec, err := resolveSnellSpecFromProfile(prof)
	if err != nil {
		return encodeProxyDelayJSON(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	return probeCustomConnDelayJSON(func(addr string, timeout time.Duration) (net.Conn, error) {
		return dialSnell(spec, addr, timeout)
	}, meta.StabilityCheck, meta.ProbeTimeoutMs)
}
