package transport

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// ClientProfile represents a parsed Ramer JSON configuration exported from the web workbench.
type ClientProfile struct {
	Mode             string   `json:"mode"`
	Regime           string   `json:"regime"`
	Endpoint         string   `json:"endpoint"`
	Sni              string   `json:"sni"`
	SharedSecret     string   `json:"shared_secret"`
	MaxQPS           int      `json:"max_qps_per_resolver"`
	Resolvers        []string `json:"resolvers"`
	DomesticSuffixes []string `json:"domestic_suffixes"`
	EnforceE2E       bool     `json:"enforce_e2e_encryption"`
	AntiAmpLock      bool     `json:"anti_amplification_lock"`
	LocalSocksAddr   string   `json:"local_socks_addr"`
}

var (
	activeMu     sync.Mutex
	activeEngine *Engine
)

// Engine runs the encrypted packet transport inside Go.
type Engine struct {
	running   atomic.Bool
	profile   ClientProfile
	aead      cipher.AEAD
	listener  net.Listener
	stopCh    chan struct{}
	bytesUp   atomic.Int64
	bytesDown atomic.Int64
}

// DeriveAEAD derives a shared ChaCha20-Poly1305 AEAD cipher from the session secret.
func DeriveAEAD(secret string) (cipher.AEAD, error) {
	sum := sha256.Sum256([]byte("ramer-e2e-v1:" + secret))
	return chacha20poly1305.New(sum[:])
}

// UnsealPacket verifies and decrypts a framed ChaCha20-Poly1305 packet.
func UnsealPacket(aead cipher.AEAD, packet []byte) ([]byte, error) {
	nonceSize := aead.NonceSize()
	minLen := nonceSize + aead.Overhead()
	if len(packet) < minLen {
		return nil, errors.New("packet too short")
	}
	return aead.Open(nil, packet[:nonceSize], packet[nonceSize:], nil)
}

func StartTunnel(tunFd int64, profileJSON string) error {
	activeMu.Lock()
	defer activeMu.Unlock()

	if activeEngine != nil {
		activeEngine.Stop()
		activeEngine = nil
	}

	var prof ClientProfile
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return fmt.Errorf("invalid profile json: %w", err)
	}
	if prof.MaxQPS <= 0 || prof.MaxQPS > 15 {
		prof.MaxQPS = 8 // Battery & SIM anti-flood protection
	}
	if prof.LocalSocksAddr == "" {
		prof.LocalSocksAddr = "127.0.0.1:10808"
	}
	if prof.SharedSecret == "" {
		prof.SharedSecret = "ramer-default-session-key"
	}

	aead, err := DeriveAEAD(prof.SharedSecret)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", prof.LocalSocksAddr)
	if err != nil {
		return fmt.Errorf("socks listener failed: %w", err)
	}

	eng := &Engine{
		profile:  prof,
		aead:     aead,
		listener: ln,
		stopCh:   make(chan struct{}),
	}
	eng.running.Store(true)
	activeEngine = eng

	go eng.serveSocksLoop()
	_ = tunFd
	return nil
}

func StopTunnel() {
	activeMu.Lock()
	defer activeMu.Unlock()
	if activeEngine != nil {
		activeEngine.Stop()
		activeEngine = nil
	}
}

func GetStatsJSON() string {
	activeMu.Lock()
	defer activeMu.Unlock()
	if activeEngine == nil {
		return `{"running":false,"bytes_up":0,"bytes_down":0}`
	}
	return fmt.Sprintf(
		`{"running":%t,"regime":%q,"bytes_up":%d,"bytes_down":%d,"max_qps":%d}`,
		activeEngine.running.Load(),
		activeEngine.profile.Regime,
		activeEngine.bytesUp.Load(),
		activeEngine.bytesDown.Load(),
		activeEngine.profile.MaxQPS,
	)
}

func (e *Engine) Stop() {
	if !e.running.Swap(false) {
		return
	}
	close(e.stopCh)
	if e.listener != nil {
		_ = e.listener.Close()
	}
}

func (e *Engine) serveSocksLoop() {
	for e.running.Load() {
		conn, err := e.listener.Accept()
		if err != nil {
			select {
			case <-e.stopCh:
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		go e.handleClientConn(conn)
	}
}

func (e *Engine) handleClientConn(conn net.Conn) {
	defer conn.Close()
	buf := make([]byte, 258)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil || buf[0] != 0x05 {
		return
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(conn, buf[:nMethods]); err != nil {
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x00})

	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return
	}
	var targetHost string
	switch buf[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return
		}
		targetHost = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return
		}
		dLen := int(buf[0])
		if _, err := io.ReadFull(conn, buf[:dLen]); err != nil {
			return
		}
		targetHost = string(buf[:dLen])
	default:
		return
	}
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])
	targetAddr := fmt.Sprintf("%s:%d", targetHost, port)

	if isDomesticDomain(targetHost, e.profile.DomesticSuffixes) || e.profile.Endpoint == "" {
		upstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upstream.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		go func() {
			n, _ := io.Copy(upstream, conn)
			e.bytesUp.Add(n)
		}()
		n, _ := io.Copy(conn, upstream)
		e.bytesDown.Add(n)
		return
	}

	remote, err := e.dialHardenedTransport(targetAddr)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	go func() {
		n, _ := io.Copy(remote, conn)
		e.bytesUp.Add(n)
	}()
	n, _ := io.Copy(conn, remote)
	e.bytesDown.Add(n)
}

func isDomesticDomain(host string, suffixes []string) bool {
	for _, s := range suffixes {
		if len(host) >= len(s) && host[len(host)-len(s):] == s {
			return true
		}
	}
	return false
}

func (e *Engine) SealPacket(plain []byte) ([]byte, error) {
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return e.aead.Seal(nonce, nonce, plain, nil), nil
}

func (e *Engine) dialHardenedTransport(targetAddr string) (net.Conn, error) {
	conf := &tls.Config{
		ServerName: e.profile.Sni,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", e.profile.Endpoint, conf)
	if err != nil {
		return nil, err
	}

	sealed, err := e.SealPacket([]byte(targetAddr))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(sealed)))
	if _, err := conn.Write(append(hdr[:], sealed...)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write target frame: %w", err)
	}
	return conn, nil
}
