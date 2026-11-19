package transport

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bepass-org/warp-plus/iputils"
	wpPsiphon "github.com/bepass-org/warp-plus/psiphon"
	"github.com/bepass-org/warp-plus/warp"
	wpConn "github.com/bepass-org/warp-plus/wireguard/conn"
	wpDevice "github.com/bepass-org/warp-plus/wireguard/device"
	wpTun "github.com/bepass-org/warp-plus/wireguard/tun"
	"github.com/flynn/noise"
	"github.com/gorilla/websocket"
	t2core "github.com/xjasonlyu/tun2socks/v2/core"
	t2device "github.com/xjasonlyu/tun2socks/v2/core/device"
	t2fdbased "github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	t2proxy "github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	xraycore "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
	gbuffer "gvisor.dev/gvisor/pkg/buffer"
	gtcpip "gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	gstack "gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// ClientProfile represents a parsed RAM VPN JSON configuration exported from Android.
type ClientProfile struct {
	Mode               string   `json:"mode"`
	WarpMode           string   `json:"warp_mode"` // "warp" | "warp-in-warp"
	Regime             string   `json:"regime"`
	Endpoint           string   `json:"endpoint"`
	SavedWarpEndpoint  string   `json:"saved_warp_endpoint"`
	WarpRegOk          bool     `json:"warp_registration_ok"`
	ConnectTimeoutSec  int      `json:"connect_timeout_sec"`
	Sni                string   `json:"sni"`
	SharedSecret       string   `json:"shared_secret"`
	MaxQPS             int      `json:"max_qps_per_resolver"`
	Resolvers          []string `json:"resolvers"`
	DomesticSuffixes   []string `json:"domestic_suffixes"`
	EnforceE2E         bool     `json:"enforce_e2e_encryption"`
	AntiAmpLock        bool     `json:"anti_amplification_lock"`
	LocalSocksAddr     string   `json:"local_socks_addr"`
	FragmentSize       int      `json:"fragment_size"`
	WarpPrivateKey     string   `json:"warp_private_key"`
	WarpPeerPublicKey  string   `json:"warp_peer_public_key"`
	WarpLocalIP        string   `json:"warp_local_ip"`
	WarpReserved       []int    `json:"warp_reserved"`
	WarpJunkCount      int      `json:"warp_junk_count"`
	WarpFallbacks      []string `json:"warp_fallbacks"`
	XrayConfigJSON     string   `json:"xray_config_json"`
	ProxyUuid          string   `json:"proxy_uuid"`
	ProxyPassword      string   `json:"proxy_password"`
	ProxyNetwork       string   `json:"proxy_network"`
	ProxyPath          string   `json:"proxy_path"`
	ProxySecurity      string   `json:"proxy_security"`
	PsiphonMode        string   `json:"psiphon_mode"`
	PsiphonDirectProto string   `json:"psiphon_direct_proto"`
	PsiphonRegion      string   `json:"psiphon_region"`
	PsiphonCdnHost     string   `json:"psiphon_cdn_host"`
	PsiphonSshUser     string   `json:"psiphon_ssh_user"`
	PsiphonSshPass     string   `json:"psiphon_ssh_pass"`
	PsiphonDataDir     string   `json:"psiphon_data_dir"`
}

type WarpAccountInfo struct {
	DeviceID       string `json:"device_id"`
	PrivateKey     string `json:"private_key"`
	PublicKey      string `json:"public_key"`
	PeerPublicKey  string `json:"peer_public_key"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
	Reserved       []int  `json:"reserved"`
	RegistrationOk bool   `json:"registration_ok"`
	StatusNote     string `json:"status_note"`
}

type WarpScanHit struct {
	Endpoint string `json:"endpoint"`
	RttMs    int64  `json:"rtt_ms"`
	Trick    string `json:"trick"`
}

type WarpScanResponse struct {
	Ok           bool          `json:"ok"`
	BestEndpoint string        `json:"best_endpoint"`
	BestRttMs    int64         `json:"best_rtt_ms"`
	Endpoints    []WarpScanHit `json:"endpoints"`
	Error        string        `json:"error,omitempty"`
}

const defaultWarpPeerPubKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

var defaultWarpFallbackEndpoints = []string{
	"162.159.192.1:2408",
	"188.114.97.3:894",
	"162.159.193.1:500",
	"162.159.195.1:4500",
	"188.114.96.12:1701",
	"162.159.192.8:859",
	"188.114.98.224:908",
	"162.159.195.15:2408",
	"188.114.96.191:880",
	"188.114.99.5:1018",
	"162.159.193.5:878",
	"188.114.97.14:4177",
}

var defaultCdnFrontingIps = []string{
	"162.159.198.1:443",
	"188.114.97.3:443",
	"162.159.135.42:443",
	"104.16.123.96:443",
}

var (
	lifecycleMu  sync.Mutex
	activeMu     sync.Mutex
	activeEngine *Engine
)

// Engine orchestrates strict protocol-isolated tunneling:
// Xray-core (V2Ray/REALITY/WG), WARP / WARP-in-WARP (Gool) WireGuard safeNet, standalone Psiphon Core, or Telegram-only DNS.
type Engine struct {
	running           atomic.Bool
	tunFd             atomic.Int64
	profile           ClientProfile
	timeoutSec        int
	aead              cipher.AEAD
	mu                sync.Mutex
	listener          net.Listener
	xrayServer        *xraycore.Instance
	httpClient        *http.Client
	tunMu             sync.Mutex
	tunDevice         t2device.Device
	tunStack          *gstack.Stack
	tunHandler        *tunnel.Tunnel
	tunActive         atomic.Bool
	warpMu            sync.Mutex
	wgDevice          *wpDevice.Device
	wgOuterDevice     *wpDevice.Device
	wgNet             *safeNet
	warpForwardCancel context.CancelFunc
	trackedMu         sync.Mutex
	trackedConns      map[io.Closer]struct{}
	sshClient         *ssh.Client
	psiphonCancel     context.CancelFunc
	psiphonBridgeLn   net.Listener
	psiphonSocksAddr  string
	warpReady         atomic.Bool
	psiphonReady      atomic.Bool
	proxyReady        atomic.Bool
	connectState      atomic.Value // "connecting" | "connected" | "failed"
	activeWarpEP      atomic.Value
	activeTransport   atomic.Value
	lastError         atomic.Value
	stopCtx           context.Context
	stopCancel        context.CancelFunc
	stopCh            chan struct{}
	stopOnce          sync.Once
	baseUp            int64
	baseDown          int64
	bytesUp           atomic.Int64
	bytesDown         atomic.Int64
}

// safeNetTun replaces wireguard/tun/netstack with a closedCh-guarded channel adapter
// that NEVER closes incomingPacket while WriteNotify is running, preventing send-on-closed-channel crashes.
type safeNetTun struct {
	ep             *channel.Endpoint
	stack          *gstack.Stack
	events         chan wpTun.Event
	notifyHandle   *channel.NotificationHandle
	incomingPacket chan *gbuffer.View
	closedCh       chan struct{}
	closeOnce      sync.Once
	mtu            int
	dnsServers     []netip.Addr
	hasV4, hasV6   bool
}

type safeNet safeNetTun

func createSafeNetTun(localAddresses, dnsServers []netip.Addr, mtu int) (*safeNetTun, *safeNet, error) {
	opts := gstack.Options{
		NetworkProtocols:   []gstack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []gstack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        true,
	}
	dev := &safeNetTun{
		ep:             channel.New(1024, uint32(mtu), ""),
		stack:          gstack.New(opts),
		events:         make(chan wpTun.Event, 10),
		incomingPacket: make(chan *gbuffer.View),
		closedCh:       make(chan struct{}),
		dnsServers:     dnsServers,
		mtu:            mtu,
	}
	sackEnabledOpt := gtcpip.TCPSACKEnabled(true)
	if tcpipErr := dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabledOpt); tcpipErr != nil {
		return nil, nil, fmt.Errorf("could not enable TCP SACK: %v", tcpipErr)
	}
	dev.notifyHandle = dev.ep.AddNotify(dev)
	if tcpipErr := dev.stack.CreateNIC(1, dev.ep); tcpipErr != nil {
		return nil, nil, fmt.Errorf("CreateNIC: %v", tcpipErr)
	}
	for _, ip := range localAddresses {
		var protoNumber gtcpip.NetworkProtocolNumber
		if ip.Is4() {
			protoNumber = ipv4.ProtocolNumber
		} else if ip.Is6() {
			protoNumber = ipv6.ProtocolNumber
		}
		protoAddr := gtcpip.ProtocolAddress{
			Protocol:          protoNumber,
			AddressWithPrefix: gtcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
		}
		if tcpipErr := dev.stack.AddProtocolAddress(1, protoAddr, gstack.AddressProperties{}); tcpipErr != nil {
			return nil, nil, fmt.Errorf("AddProtocolAddress(%v): %v", ip, tcpipErr)
		}
		if ip.Is4() {
			dev.hasV4 = true
		} else if ip.Is6() {
			dev.hasV6 = true
		}
	}
	if dev.hasV4 {
		dev.stack.AddRoute(gtcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	}
	if dev.hasV6 {
		dev.stack.AddRoute(gtcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}
	dev.events <- wpTun.EventUp
	return dev, (*safeNet)(dev), nil
}

func (tun *safeNetTun) Name() (string, error)   { return "go", nil }
func (tun *safeNetTun) File() *os.File           { return nil }
func (tun *safeNetTun) Events() <-chan wpTun.Event { return tun.events }
func (tun *safeNetTun) MTU() (int, error)        { return tun.mtu, nil }
func (tun *safeNetTun) BatchSize() int           { return 1 }

func (tun *safeNetTun) Read(buf [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-tun.closedCh:
		return 0, os.ErrClosed
	case view, ok := <-tun.incomingPacket:
		if !ok || view == nil {
			return 0, os.ErrClosed
		}
		n, err := view.Read(buf[0][offset:])
		view.Release()
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	}
}

func (tun *safeNetTun) Write(buf [][]byte, offset int) (int, error) {
	select {
	case <-tun.closedCh:
		return 0, os.ErrClosed
	default:
	}
	for _, b := range buf {
		packet := b[offset:]
		if len(packet) == 0 {
			continue
		}
		pkb := gstack.NewPacketBuffer(gstack.PacketBufferOptions{Payload: gbuffer.MakeWithData(packet)})
		switch packet[0] >> 4 {
		case 4:
			tun.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		case 6:
			tun.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
		default:
			pkb.DecRef()
			return 0, syscall.EAFNOSUPPORT
		}
	}
	return len(buf), nil
}

func (tun *safeNetTun) WriteNotify() {
	for {
		select {
		case <-tun.closedCh:
			return
		default:
		}
		pkt := tun.ep.Read()
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		select {
		case tun.incomingPacket <- view:
		case <-tun.closedCh:
			view.Release()
			return
		}
	}
}

func (tun *safeNetTun) Close() error {
	tun.closeOnce.Do(func() {
		close(tun.closedCh)
		if tun.notifyHandle != nil {
			tun.ep.RemoveNotify(tun.notifyHandle)
		}
		tun.stack.RemoveNIC(1)
		tun.stack.Close()
		tun.stack.Wait()
		tun.ep.Close()
		if tun.events != nil {
			close(tun.events)
		}
	})
	return nil
}

func convertSafeFullAddr(endpoint netip.AddrPort) (gtcpip.FullAddress, gtcpip.NetworkProtocolNumber) {
	var protoNumber gtcpip.NetworkProtocolNumber
	if endpoint.Addr().Is4() {
		protoNumber = ipv4.ProtocolNumber
	} else {
		protoNumber = ipv6.ProtocolNumber
	}
	return gtcpip.FullAddress{
		NIC:  1,
		Addr: gtcpip.AddrFromSlice(endpoint.Addr().AsSlice()),
		Port: endpoint.Port(),
	}, protoNumber
}

func (netw *safeNet) DialContextTCPAddrPort(ctx context.Context, addr netip.AddrPort) (*gonet.TCPConn, error) {
	select {
	case <-netw.closedCh:
		return nil, net.ErrClosed
	default:
	}
	fa, pn := convertSafeFullAddr(addr)
	return gonet.DialContextTCP(ctx, netw.stack, fa, pn)
}

func (netw *safeNet) DialUDPAddrPort(laddr, raddr netip.AddrPort) (*gonet.UDPConn, error) {
	select {
	case <-netw.closedCh:
		return nil, net.ErrClosed
	default:
	}
	var lfa *gtcpip.FullAddress
	var rfa *gtcpip.FullAddress
	var pn gtcpip.NetworkProtocolNumber
	if laddr.IsValid() && (laddr.Port() > 0 || laddr.Addr().IsValid()) {
		var tmp gtcpip.FullAddress
		tmp, pn = convertSafeFullAddr(laddr)
		lfa = &tmp
	}
	if raddr.IsValid() && raddr.Addr().IsValid() {
		var tmp gtcpip.FullAddress
		tmp, pn = convertSafeFullAddr(raddr)
		rfa = &tmp
	}
	if pn == 0 {
		if netw.hasV4 {
			pn = ipv4.ProtocolNumber
		} else {
			pn = ipv6.ProtocolNumber
		}
	}
	return gonet.DialUDP(netw.stack, lfa, rfa, pn)
}

func (netw *safeNet) DialUDP(laddr, raddr *net.UDPAddr) (*gonet.UDPConn, error) {
	var la, ra netip.AddrPort
	if laddr != nil {
		if ip, ok := netip.AddrFromSlice(laddr.IP); ok {
			la = netip.AddrPortFrom(ip.Unmap(), uint16(laddr.Port))
		}
	}
	if raddr != nil {
		if ip, ok := netip.AddrFromSlice(raddr.IP); ok {
			ra = netip.AddrPortFrom(ip.Unmap(), uint16(raddr.Port))
		}
	}
	return netw.DialUDPAddrPort(la, ra)
}

func (netw *safeNet) resolveHostV4(ctx context.Context, host string) (netip.Addr, error) {
	if z := strings.LastIndexByte(host, '%'); z != -1 {
		host = host[:z]
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	q := buildDNSQueryPacket(host, 1)
	if q == nil {
		return netip.Addr{}, fmt.Errorf("invalid hostname: %s", host)
	}
	servers := netw.dnsServers
	if len(servers) == 0 {
		servers = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	var lastErr error
	for _, srv := range servers {
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
		c, err := netw.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(srv, 53))
		if err != nil {
			lastErr = err
			continue
		}
		dl := time.Now().Add(3 * time.Second)
		if d, ok := ctx.Deadline(); ok && d.Before(dl) {
			dl = d
		}
		_ = c.SetDeadline(dl)
		_, wErr := c.Write(q)
		if wErr != nil {
			_ = c.Close()
			lastErr = wErr
			continue
		}
		resp := make([]byte, 1500)
		rn, rErr := c.Read(resp)
		_ = c.Close()
		if rErr == nil && rn > 0 {
			if ipStr := extractFirstARecord(resp[:rn]); ipStr != "" {
				if parsed, pErr := netip.ParseAddr(ipStr); pErr == nil {
					return parsed.Unmap(), nil
				}
			}
			lastErr = fmt.Errorf("no A record for %s", host)
		} else {
			lastErr = rErr
		}
	}
	if lastErr == nil {
		lastErr = errors.New("dns resolution failed")
	}
	return netip.Addr{}, lastErr
}

func (netw *safeNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if netw == nil {
		return nil, errors.New("nil netstack")
	}
	select {
	case <-netw.closedCh:
		return nil, net.ErrClosed
	default:
	}
	host, sport, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(sport)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port: %s", sport)
	}
	ip, err := netw.resolveHostV4(ctx, host)
	if err != nil {
		return nil, err
	}
	ap := netip.AddrPortFrom(ip, uint16(port))
	switch {
	case strings.HasPrefix(network, "tcp"):
		return netw.DialContextTCPAddrPort(ctx, ap)
	case strings.HasPrefix(network, "udp"):
		return netw.DialUDPAddrPort(netip.AddrPort{}, ap)
	default:
		return nil, net.UnknownNetworkError(network)
	}
}

// safeWarpBind implements wpConn.Bind with IPv4-first binding so IPv6/GSO socket restrictions
// on Android or restricted networks never close or disable the IPv4 WireGuard UDP socket.
type safeWarpBind struct {
	mu   sync.Mutex
	v4   *net.UDPConn
	v6   *net.UDPConn
	port uint16
}

type safeWarpEndpoint netip.AddrPort

func (e safeWarpEndpoint) ClearSrc()           {}
func (e safeWarpEndpoint) SrcToString() string { return "" }
func (e safeWarpEndpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e safeWarpEndpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary()
	return b
}
func (e safeWarpEndpoint) DstIP() netip.Addr { return netip.AddrPort(e).Addr() }
func (e safeWarpEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

func newSafeWarpBind() wpConn.Bind {
	return &safeWarpBind{}
}

func (b *safeWarpBind) Open(uport uint16) ([]wpConn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.v4 != nil || b.v6 != nil {
		return nil, 0, wpConn.ErrBindAlreadyOpen
	}

	var err4, err6 error
	b.v4, err4 = net.ListenUDP("udp4", &net.UDPAddr{Port: int(uport)})
	if err4 == nil {
		b.port = uint16(b.v4.LocalAddr().(*net.UDPAddr).Port)
		uport = b.port
	}
	// IPv6 is strictly best-effort; never fail or close v4 if udp6 returns EOPNOTSUPP/EAFNOSUPPORT/EACCES.
	b.v6, err6 = net.ListenUDP("udp6", &net.UDPAddr{Port: int(uport)})
	if err4 != nil && err6 != nil {
		return nil, 0, fmt.Errorf("udp bind failed: v4=%v, v6=%v", err4, err6)
	}
	if b.v6 != nil && b.port == 0 {
		b.port = uint16(b.v6.LocalAddr().(*net.UDPAddr).Port)
	}

	fns := make([]wpConn.ReceiveFunc, 0, 2)
	if b.v4 != nil {
		c := b.v4
		fns = append(fns, func(bufs [][]byte, sizes []int, eps []wpConn.Endpoint) (int, error) {
			n, addr, err := c.ReadFromUDPAddrPort(bufs[0])
			if addr.IsValid() {
				eps[0] = safeWarpEndpoint(netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()))
			}
			sizes[0] = n
			if err != nil {
				return 0, err
			}
			return 1, nil
		})
	}
	if b.v6 != nil {
		c := b.v6
		fns = append(fns, func(bufs [][]byte, sizes []int, eps []wpConn.Endpoint) (int, error) {
			n, addr, err := c.ReadFromUDPAddrPort(bufs[0])
			if addr.IsValid() {
				eps[0] = safeWarpEndpoint(netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()))
			}
			sizes[0] = n
			if err != nil {
				return 0, err
			}
			return 1, nil
		})
	}
	return fns, b.port, nil
}

func (b *safeWarpBind) Close() error {
	b.mu.Lock()
	v4, v6 := b.v4, b.v6
	b.v4, b.v6 = nil, nil
	b.mu.Unlock()
	var err error
	if v4 != nil {
		if cErr := v4.Close(); cErr != nil {
			err = cErr
		}
	}
	if v6 != nil {
		if cErr := v6.Close(); cErr != nil && err == nil {
			err = cErr
		}
	}
	return err
}

func (b *safeWarpBind) SetMark(mark uint32) error { return nil }

func (b *safeWarpBind) Send(bufs [][]byte, ep wpConn.Endpoint) error {
	b.mu.Lock()
	v4, v6 := b.v4, b.v6
	b.mu.Unlock()

	se, ok := ep.(safeWarpEndpoint)
	if !ok {
		return errors.New("invalid endpoint type")
	}
	ap := netip.AddrPort(se)
	if ap.Addr().Is4() {
		if v4 == nil {
			return syscall.EAFNOSUPPORT
		}
		for _, buf := range bufs {
			if _, err := v4.WriteToUDPAddrPort(buf, ap); err != nil {
				return err
			}
		}
		return nil
	}
	if v6 == nil {
		return syscall.EAFNOSUPPORT
	}
	for _, buf := range bufs {
		if _, err := v6.WriteToUDPAddrPort(buf, ap); err != nil {
			return err
		}
	}
	return nil
}

func (b *safeWarpBind) ParseEndpoint(s string) (wpConn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		host, portStr, splitErr := net.SplitHostPort(s)
		if splitErr != nil {
			return nil, err
		}
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 0 || p > 65535 {
			return nil, err
		}
		ips, lErr := net.LookupIP(host)
		if lErr != nil || len(ips) == 0 {
			return nil, err
		}
		ip, ok := netip.AddrFromSlice(ips[0])
		if !ok {
			return nil, err
		}
		ap = netip.AddrPortFrom(ip.Unmap(), uint16(p))
	}
	return safeWarpEndpoint(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())), nil
}

func (b *safeWarpBind) BatchSize() int { return 1 }

// Tracked connection helpers prevent orphaned netstack sockets from panicking during disconnect.
func (e *Engine) trackConn(c io.Closer) {
	if c == nil {
		return
	}
	e.trackedMu.Lock()
	if e.trackedConns == nil {
		e.trackedConns = make(map[io.Closer]struct{})
	}
	if e.running.Load() {
		e.trackedConns[c] = struct{}{}
	} else {
		e.trackedMu.Unlock()
		_ = c.Close()
		return
	}
	e.trackedMu.Unlock()
}

func (e *Engine) untrackConn(c io.Closer) {
	if c == nil {
		return
	}
	e.trackedMu.Lock()
	delete(e.trackedConns, c)
	e.trackedMu.Unlock()
}

func (e *Engine) closeTrackedConns() {
	e.trackedMu.Lock()
	conns := make([]io.Closer, 0, len(e.trackedConns))
	for c := range e.trackedConns {
		conns = append(conns, c)
	}
	e.trackedConns = nil
	e.trackedMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// GenerateX25519KeyPair produces a genuine RFC 7748 Curve25519 private/public keypair in base64.
func GenerateX25519KeyPair() (string, string, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// RegisterWarpAccountJSON enrolls a free Cloudflare WARP WireGuard keypair using clean direct + fragmented TLS fallbacks.
func RegisterWarpAccountJSON() string {
	acct := registerWarpAccount(nil)
	raw, err := json.Marshal(acct)
	if err != nil {
		return `{"registration_ok":false,"status_note":"marshal error"}`
	}
	return string(raw)
}

func registerWarpAccount(tunnelNet *safeNet) WarpAccountInfo {
	privB64, pubB64, err := GenerateX25519KeyPair()
	if err != nil {
		return WarpAccountInfo{
			PeerPublicKey:  defaultWarpPeerPubKey,
			IPv4:           "172.16.0.2/32",
			IPv6:           "2606:4700:110::2/128",
			Reserved:       []int{0, 0, 0},
			RegistrationOk: false,
			StatusNote:     "خطا در تولید کلید Curve25519",
		}
	}

	reqBody, _ := json.Marshal(map[string]any{
		"key":          pubB64,
		"install_id":   "",
		"fcm_token":    "",
		"tos":          time.Now().UTC().Format(time.RFC3339Nano),
		"type":         "Android",
		"model":        "Android",
		"locale":       "en_US",
		"warp_enabled": true,
	})

	attempts := []struct {
		url      string
		fragSize int
	}{
		{"https://api.cloudflareclient.com/v0a4005/reg", 0},
		{"https://162.159.135.42/v0a4005/reg", 5},
		{"https://188.114.97.3/v0a4005/reg", 5},
		{"https://162.159.198.1/v0a4005/reg", 5},
		{"https://162.159.192.1/v0a4005/reg", 5},
		{"https://104.16.123.96/v0a4005/reg", 5},
		{"https://api.cloudflareclient.com/v0a2158/reg", 5},
	}

	scanAttempts := attempts
	if tunnelNet != nil && len(scanAttempts) > 2 {
		scanAttempts = scanAttempts[:2]
	}

	for _, att := range scanAttempts {
		var client *http.Client
		if tunnelNet != nil {
			client = newTunnelCloudflareHTTPClient(tunnelNet)
		} else {
			client = newCleanCloudflareHTTPClient(att.fragSize)
		}
		req, reqErr := http.NewRequest("POST", att.url, bytes.NewReader(reqBody))
		if reqErr != nil {
			continue
		}
		req.Host = "api.cloudflareclient.com"
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("User-Agent", "okhttp/3.12.1")
		req.Header.Set("CF-Client-Version", "a-6.30-3596")

		resp, doErr := client.Do(req)
		if doErr != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32768))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
			continue
		}

		var parsed struct {
			ID     string `json:"id"`
			Config struct {
				ClientID  string `json:"client_id"`
				Interface struct {
					Addresses struct {
						V4 string `json:"v4"`
						V6 string `json:"v6"`
					} `json:"addresses"`
				} `json:"interface"`
				Peers []struct {
					PublicKey string `json:"public_key"`
				} `json:"peers"`
			} `json:"config"`
		}
		if jsonErr := json.Unmarshal(body, &parsed); jsonErr != nil {
			continue
		}

		reserved := []int{0, 0, 0}
		if parsed.Config.ClientID != "" {
			if dec, decErr := base64.StdEncoding.DecodeString(parsed.Config.ClientID); decErr == nil && len(dec) >= 3 {
				reserved = []int{int(dec[0]), int(dec[1]), int(dec[2])}
			}
		}

		peerKey := defaultWarpPeerPubKey
		if len(parsed.Config.Peers) > 0 && parsed.Config.Peers[0].PublicKey != "" {
			peerKey = parsed.Config.Peers[0].PublicKey
		}
		v4 := parsed.Config.Interface.Addresses.V4
		if v4 == "" {
			v4 = "172.16.0.2"
		}
		if !strings.Contains(v4, "/") {
			v4 += "/32"
		}
		v6 := parsed.Config.Interface.Addresses.V6
		if v6 == "" {
			v6 = "2606:4700:110::2"
		}
		if !strings.Contains(v6, "/") {
			v6 += "/128"
		}

		return WarpAccountInfo{
			DeviceID:       parsed.ID,
			PrivateKey:     privB64,
			PublicKey:      pubB64,
			PeerPublicKey:  peerKey,
			IPv4:           v4,
			IPv6:           v6,
			Reserved:       reserved,
			RegistrationOk: true,
			StatusNote:     "ثبت‌نام زنده WARP با کلید X25519 و Client-ID کلودفلر انجام شد.",
		}
	}

	return WarpAccountInfo{
		DeviceID:       fmt.Sprintf("local-%d", time.Now().Unix()),
		PrivateKey:     privB64,
		PublicKey:      pubB64,
		PeerPublicKey:  defaultWarpPeerPubKey,
		IPv4:           "172.16.0.2/32",
		IPv6:           "2606:4700:110::2/128",
		Reserved:       []int{0, 0, 0},
		RegistrationOk: false,
		StatusNote:     "ارتباط با API ثبت‌نام کلودفلر برقرار نشد.",
	}
}

func newTunnelCloudflareHTTPClient(tunnelNet *safeNet) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return tunnelNet.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			ServerName:       "api.cloudflareclient.com",
			CurvePreferences: []tls.CurveID{tls.X25519},
		},
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: 6 * time.Second}
}

// ScanWarpEndpointsJSON runs a live Noise+t1/t2 UDP handshake scan over warp.WarpPrefixes() and 55 WARP ports.
func ScanWarpEndpointsJSON(privKeyB64, peerPubKeyB64 string) string {
	priv := strings.TrimSpace(privKeyB64)
	peer := strings.TrimSpace(peerPubKeyB64)
	if peer == "" {
		peer = defaultWarpPeerPubKey
	}
	if priv == "" {
		if gPriv, _, err := GenerateX25519KeyPair(); err == nil {
			priv = gPriv
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	hits := scanWarpEndpointsParallel(ctx, priv, peer, [3]byte{}, defaultWarpFallbackEndpoints[:4], 5, 20, nil)
	resp := WarpScanResponse{
		Ok:        len(hits) > 0,
		Endpoints: hits,
	}
	if len(hits) > 0 {
		resp.BestEndpoint = hits[0].Endpoint
		resp.BestRttMs = hits[0].RttMs
	} else {
		resp.Error = "پاسخ هندشیک WireGuard در مهلت اسکن دریافت نشد"
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return `{"ok":false,"endpoints":[],"error":"marshal error"}`
	}
	return string(raw)
}

func cryptoRandInt(min, max uint64) uint64 {
	if max <= min {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min)))
	if err != nil {
		return min
	}
	return min + n.Uint64()
}

func sendTrickPacketBurst(ctx context.Context, udpConn net.Conn, trick string, countMin, countMax, sleepMinMs, sleepMaxMs int) error {
	if trick == "" || trick == "t0" {
		return nil
	}
	var wHeader []byte
	if trick == "t2" {
		clist := []byte{0xDC, 0xDE, 0xD3, 0xD9, 0xD0, 0xEC, 0xEE, 0xE3}
		wHeader = []byte{
			clist[cryptoRandInt(0, uint64(len(clist)))],
			0x00, 0x00, 0x00, 0x01, 0x08,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x44, 0xD0,
		}
		_, _ = rand.Read(wHeader[6:14])
	}
	numPackets := int(cryptoRandInt(uint64(countMin), uint64(countMax+1)))
	maxLen := len(wHeader) + 115
	pkt := make([]byte, maxLen)
	for i := 0; i < numPackets; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		minSz := len(wHeader) + 16
		pktSize := int(cryptoRandInt(uint64(minSz), uint64(maxLen+1)))
		_, _ = rand.Read(pkt[len(wHeader):pktSize])
		copy(pkt[0:], wHeader)
		if _, err := udpConn.Write(pkt[:pktSize]); err != nil {
			return err
		}
		delay := time.Duration(cryptoRandInt(uint64(sleepMinMs), uint64(sleepMaxMs+1))) * time.Millisecond
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	return nil
}

func buildWarpInitiationPacket(
	privKeyB64 string,
	peerPubKeyB64 string,
	reserved [3]byte,
) ([]byte, *noise.HandshakeState, error) {
	privRaw, err := base64.StdEncoding.DecodeString(privKeyB64)
	if err != nil || len(privRaw) != 32 {
		return nil, nil, errors.New("invalid private key")
	}
	peerRaw, err := base64.StdEncoding.DecodeString(peerPubKeyB64)
	if err != nil || len(peerRaw) != 32 {
		return nil, nil, errors.New("invalid peer key")
	}
	var privArr, pubArr [32]byte
	copy(privArr[:], privRaw)
	curve25519.ScalarBaseMult(&pubArr, &privArr)
	staticKP := noise.DHKey{Private: privRaw, Public: pubArr[:]}

	ephPriv := make([]byte, 32)
	if _, err := rand.Read(ephPriv); err != nil {
		return nil, nil, err
	}
	ephPub, err := curve25519.X25519(ephPriv, curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	ephKP := noise.DHKey{Private: ephPriv, Public: ephPub}

	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:           cs,
		Pattern:               noise.HandshakeIK,
		Initiator:             true,
		StaticKeypair:         staticKP,
		PeerStatic:            peerRaw,
		Prologue:              []byte("WireGuard v1 zx2c4 Jason@zx2c4.com"),
		PresharedKey:          make([]byte, 32),
		PresharedKeyPlacement: 2,
		EphemeralKeypair:      ephKP,
		Random:                rand.Reader,
	})
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	const taiEpochOffset = int64(4611686018427387914)
	var tai [12]byte
	binary.BigEndian.PutUint64(tai[:8], uint64(taiEpochOffset+now.Unix()))
	binary.BigEndian.PutUint32(tai[8:], uint32(now.Nanosecond()))

	msg, _, _, err := hs.WriteMessage(nil, tai[:])
	if err != nil {
		return nil, nil, err
	}
	var initPkt bytes.Buffer
	initPkt.Write([]byte{1, 0, 0, 0})
	_ = binary.Write(&initPkt, binary.LittleEndian, uint32(28))
	initPkt.Write(msg)

	macKeyHash := blake2s.Sum256(append([]byte("mac1----"), peerRaw...))
	macHasher, err := blake2s.New128(macKeyHash[:])
	if err != nil {
		return nil, nil, err
	}
	_, _ = macHasher.Write(initPkt.Bytes())
	mac1 := macHasher.Sum(nil)
	initPkt.Write(mac1[:16])
	initPkt.Write(make([]byte, 16))
	// Mirror wireguard/device peer.SendBuffers: stamp Cloudflare reserved bytes AFTER mac1 computation.
	pktBytes := append([]byte(nil), initPkt.Bytes()...)
	copy(pktBytes[1:4], reserved[:])
	return pktBytes, hs, nil
}

func probeWarpNoiseHandshake(
	ctx context.Context,
	ep string,
	privKeyB64 string,
	peerPubKeyB64 string,
	reserved [3]byte,
	trick string,
) (time.Duration, error) {
	pktBytes, hs, err := buildWarpInitiationPacket(privKeyB64, peerPubKeyB64, reserved)
	if err != nil {
		return 0, err
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", ep)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	if trick != "" && trick != "t0" {
		if err := sendTrickPacketBurst(ctx, conn, trick, 16, 28, 45, 95); err != nil {
			return 0, err
		}
	}

	t0 := time.Now()
	if _, err := conn.Write(pktBytes); err != nil {
		return 0, err
	}
	dl := time.Now().Add(2600 * time.Millisecond)
	if dline, ok := ctx.Deadline(); ok && dline.Before(dl) {
		dl = dline
	}
	_ = conn.SetReadDeadline(dl)
	resp := make([]byte, 128)
	n, err := conn.Read(resp)
	if err != nil {
		return 0, err
	}
	rtt := time.Since(t0)
	if n < 60 || resp[0] != 2 {
		return 0, errors.New("invalid wireguard handshake response")
	}
	ourIndex := binary.LittleEndian.Uint32(resp[8:12])
	if ourIndex != 28 {
		return 0, errors.New("unexpected handshake index")
	}
	payload, _, _, err := hs.ReadMessage(nil, resp[12:60])
	if err != nil || len(payload) != 0 {
		return 0, errors.New("handshake noise verification failed")
	}
	return rtt, nil
}

func generateRandomWarpEndpoints(count int) []string {
	prefixes := warp.WarpPrefixes()
	v4Prefixes := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p.Addr().Is4() {
			v4Prefixes = append(v4Prefixes, p)
		}
	}
	ports := warp.WarpPorts()
	out := make([]string, 0, count)
	seen := make(map[string]bool, count)
	for attempts := 0; len(out) < count && attempts < count*4; attempts++ {
		pref := v4Prefixes[cryptoRandInt(0, uint64(len(v4Prefixes)))]
		randIP, err := iputils.RandomIPFromPrefix(pref)
		if err != nil {
			continue
		}
		port := ports[cryptoRandInt(0, uint64(len(ports)))]
		ep := netip.AddrPortFrom(randIP, port).String()
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	return out
}

func scanWarpEndpointsParallel(
	ctx context.Context,
	privKeyB64 string,
	peerPubKeyB64 string,
	reserved [3]byte,
	seeded []string,
	maxHits int,
	totalCandidates int,
	trickSet []string,
) []WarpScanHit {
	if len(trickSet) == 0 {
		trickSet = []string{"t2", "t1"}
	}
	pool := make([]string, 0, len(seeded)+totalCandidates)
	seen := make(map[string]bool)
	for _, s := range seeded {
		ns := normalizeWarpEndpoint(s)
		if ns != "" && !seen[ns] {
			seen[ns] = true
			pool = append(pool, ns)
		}
	}
	for _, rnd := range generateRandomWarpEndpoints(totalCandidates) {
		if !seen[rnd] {
			seen[rnd] = true
			pool = append(pool, rnd)
		}
	}
	if len(pool) == 0 {
		return nil
	}

	type job struct {
		ep    string
		trick string
	}
	jobs := make(chan job, len(pool))
	for idx, ep := range pool {
		jobs <- job{ep: ep, trick: trickSet[idx%len(trickSet)]}
	}
	close(jobs)

	var (
		mu   sync.Mutex
		hits []WarpScanHit
	)
	scanCtx, scanCancel := context.WithCancel(ctx)
	defer scanCancel()

	workers := 6
	if len(pool) < workers {
		workers = len(pool)
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer func() { _ = recover() }()
			defer wg.Done()
			for j := range jobs {
				if scanCtx.Err() != nil {
					return
				}
				stepCtx, stepCancel := context.WithTimeout(scanCtx, 5500*time.Millisecond)
				rtt, err := probeWarpNoiseHandshake(stepCtx, j.ep, privKeyB64, peerPubKeyB64, reserved, j.trick)
				stepCancel()
				if err == nil {
					mu.Lock()
					hits = append(hits, WarpScanHit{
						Endpoint: j.ep,
						RttMs:    max(1, rtt.Milliseconds()),
						Trick:    j.trick,
					})
					done := len(hits) >= maxHits
					mu.Unlock()
					if done {
						scanCancel()
						return
					}
				}
			}
		}()
	}
	wg.Wait()

	sort.Slice(hits, func(i, j int) bool {
		return hits[i].RttMs < hits[j].RttMs
	})
	return hits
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

// fragmentingConn splits the initial TLS ClientHello TCP write into small slices when fragSize > 0.
type fragmentingConn struct {
	net.Conn
	fragSize int
	doneOnce sync.Once
}

func (c *fragmentingConn) Write(p []byte) (int, error) {
	didFrag := false
	var fragErr error
	var fragWritten int

	c.doneOnce.Do(func() {
		if c.fragSize > 0 && len(p) > c.fragSize && len(p) >= 3 && p[0] == 0x16 && p[1] == 0x03 {
			didFrag = true
			if tcpConn, ok := c.Conn.(*net.TCPConn); ok {
				_ = tcpConn.SetNoDelay(true)
			}
			for off := 0; off < len(p); {
				end := off + c.fragSize
				if end > len(p) {
					end = len(p)
				}
				n, err := c.Conn.Write(p[off:end])
				fragWritten += n
				if err != nil {
					fragErr = err
					return
				}
				off = end
				if off < len(p) {
					time.Sleep(4 * time.Millisecond)
				}
			}
		}
	})
	if didFrag {
		return fragWritten, fragErr
	}
	return c.Conn.Write(p)
}

func newCleanCloudflareHTTPClient(fragSize int) *http.Client {
	dialer := &net.Dialer{Timeout: 3200 * time.Millisecond}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if fragSize > 0 {
				return &fragmentingConn{Conn: rawConn, fragSize: fragSize}, nil
			}
			return rawConn, nil
		},
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			ServerName:       "api.cloudflareclient.com",
			CurvePreferences: []tls.CurveID{tls.X25519},
		},
		IdleConnTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 3800 * time.Millisecond}
}

func newFragmentedHTTPClient(fragSize int) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if fragSize > 0 {
				return &fragmentingConn{Conn: rawConn, fragSize: fragSize}, nil
			}
			return rawConn, nil
		},
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			ServerName:       "cloudflare-dns.com",
			CurvePreferences: []tls.CurveID{tls.X25519},
		},
		IdleConnTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func StartTunnel(tunFd int64, profileJSON string) error {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	activeMu.Lock()
	prev := activeEngine
	activeEngine = nil
	activeMu.Unlock()

	if prev != nil {
		prev.Stop()
	}

	var prof ClientProfile
	if strings.TrimSpace(profileJSON) != "" {
		if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
			return fmt.Errorf("invalid profile json: %w", err)
		}
	}
	if prof.MaxQPS <= 0 || prof.MaxQPS > 15 {
		prof.MaxQPS = 8
	}
	if prof.LocalSocksAddr == "" {
		prof.LocalSocksAddr = "127.0.0.1:10808"
	}
	if prof.SharedSecret == "" {
		prof.SharedSecret = "ramer-default-session-key"
	}
	if prof.Regime == "" {
		prof.Regime = "mci"
	}
	if prof.ConnectTimeoutSec < 15 || prof.ConnectTimeoutSec > 120 {
		prof.ConnectTimeoutSec = 60
	}
	if prof.FragmentSize < 0 || prof.FragmentSize > 64 {
		if prof.Regime == "standard" {
			prof.FragmentSize = 0
		} else {
			prof.FragmentSize = 5
		}
	}
	if prof.WarpJunkCount < 0 || prof.WarpJunkCount > 12 {
		switch prof.Regime {
		case "standard":
			prof.WarpJunkCount = 0
		case "normal":
			prof.WarpJunkCount = 2
		default:
			prof.WarpJunkCount = 4
		}
	}
	if prof.Mode == "" {
		prof.Mode = "warp"
	}
	if prof.WarpMode == "" {
		prof.WarpMode = "warp"
	}

	aead, err := DeriveAEAD(prof.SharedSecret)
	if err != nil {
		return err
	}

	snap := statistic.DefaultManager.Snapshot()
	stopCtx, stopCancel := context.WithCancel(context.Background())
	eng := &Engine{
		profile:      prof,
		timeoutSec:   prof.ConnectTimeoutSec,
		aead:         aead,
		httpClient:   newFragmentedHTTPClient(prof.FragmentSize),
		stopCtx:      stopCtx,
		stopCancel:   stopCancel,
		stopCh:       make(chan struct{}),
		trackedConns: make(map[io.Closer]struct{}),
		baseUp:       int64(snap.UploadTotal),
		baseDown:     int64(snap.DownloadTotal),
	}
	eng.tunFd.Store(tunFd)
	eng.activeWarpEP.Store("")
	eng.lastError.Store("")
	eng.connectState.Store("connecting")
	eng.activeTransport.Store("در حال آماده‌سازی هسته اتصال...")
	eng.running.Store(true)

	isXrayMode := prof.Mode == "xray" || prof.Mode == "vless" || prof.Mode == "vmess" || prof.Mode == "trojan" || prof.Mode == "ss" || prof.Mode == "wireguard" || prof.Mode == "socks" || prof.Mode == "http"
	if isXrayMode {
		if strings.TrimSpace(prof.XrayConfigJSON) == "" {
			eng.markFailed("پیکربندی Xray خالی است؛ لطفاً لینک V2Ray معتبر وارد کنید.", "خطای پیکربندی V2Ray")
			if fd := eng.tunFd.Swap(-1); fd > 0 {
				_ = syscall.Close(int(fd))
			}
			return errors.New("empty xray config json")
		}
		overridePort := 0
		if testLn, testErr := net.Listen("tcp", prof.LocalSocksAddr); testErr == nil {
			_ = testLn.Close()
		} else if ap, apErr := allocateFreeLoopbackAddrPort(); apErr == nil {
			overridePort = int(ap.Port())
			prof.LocalSocksAddr = ap.String()
			eng.profile.LocalSocksAddr = prof.LocalSocksAddr
		}
		preparedJSON := prepareXrayConfigForEngine(prof.XrayConfigJSON, overridePort)
		xcfg, loadErr := xraycore.LoadConfig("json", strings.NewReader(preparedJSON))
		if loadErr != nil {
			eng.markFailed("خطای پیکربندی Xray: "+loadErr.Error(), "خطای پیکربندی Xray")
			if fd := eng.tunFd.Swap(-1); fd > 0 {
				_ = syscall.Close(int(fd))
			}
			return fmt.Errorf("xray config error: %w", loadErr)
		}
		xsrv, newErr := xraycore.New(xcfg)
		if newErr != nil {
			eng.markFailed("خطای ساخت هسته Xray: "+newErr.Error(), "خطای ساخت هسته Xray")
			if fd := eng.tunFd.Swap(-1); fd > 0 {
				_ = syscall.Close(int(fd))
			}
			return fmt.Errorf("xray init error: %w", newErr)
		}
		if startErr := xsrv.Start(); startErr != nil {
			_ = xsrv.Close()
			eng.markFailed("خطای اجرای Xray: "+startErr.Error(), "خطای اجرای Xray")
			if fd := eng.tunFd.Swap(-1); fd > 0 {
				_ = syscall.Close(int(fd))
			}
			return fmt.Errorf("xray start error: %w", startErr)
		}
		eng.xrayServer = xsrv
		eng.activeTransport.Store("در حال برقراری ارتباط واقعی با سرور V2Ray...")
		go eng.verifyXrayConnectivity()
	} else {
		ln, lErr := net.Listen("tcp", prof.LocalSocksAddr)
		if lErr != nil {
			ln, lErr = net.Listen("tcp", "127.0.0.1:0")
			if lErr != nil {
				eng.running.Store(false)
				if fd := eng.tunFd.Swap(-1); fd > 0 {
					_ = syscall.Close(int(fd))
				}
				return fmt.Errorf("socks listener failed: %w", lErr)
			}
			prof.LocalSocksAddr = ln.Addr().String()
			eng.profile.LocalSocksAddr = prof.LocalSocksAddr
		}
		eng.listener = ln
		go eng.serveSocksLoop()

		switch prof.Mode {
		case "warp":
			go eng.startWarpSession()
		case "psiphon":
			go eng.startPsiphonSession()
		case "blackout-dns":
			go eng.verifyDnsSession()
		default:
			eng.markFailed("پروتکل انتخابی ناشناخته است: "+prof.Mode, "پروتکل نامعتبر")
		}
	}

	activeMu.Lock()
	activeEngine = eng
	activeMu.Unlock()

	if tunFd > 0 {
		var st syscall.Stat_t
		if fErr := syscall.Fstat(int(tunFd), &st); fErr != nil {
			activeMu.Lock()
			if activeEngine == eng {
				activeEngine = nil
			}
			activeMu.Unlock()
			eng.tunFd.Store(-1)
			eng.Stop()
			return fmt.Errorf("invalid tun fd %d: %w", tunFd, fErr)
		}
		if _, _, hpErr := net.SplitHostPort(prof.LocalSocksAddr); hpErr != nil {
			prof.LocalSocksAddr = "127.0.0.1:10808"
		}
		tunMtu := 1280
		if prof.Mode == "warp" {
			tunMtu = 1200
		}

		if startTunErr := eng.startTunStack(tunFd, prof.LocalSocksAddr, tunMtu); startTunErr != nil {
			activeMu.Lock()
			if activeEngine == eng {
				activeEngine = nil
			}
			activeMu.Unlock()
			eng.Stop()
			return startTunErr
		}
	}

	return nil
}

// startTunStack sets up per-Engine tun2socks stack without global singletons or log.Fatalf.
func (e *Engine) startTunStack(tunFd int64, socksAddr string, mtu int) error {
	s5, err := t2proxy.NewSocks5(socksAddr, "", "")
	if err != nil {
		return fmt.Errorf("tun socks5 init: %w", err)
	}
	tunHandler := tunnel.New(s5, statistic.DefaultManager)
	tunHandler.ProcessAsync()

	tunDev, err := t2fdbased.Open(strconv.FormatInt(tunFd, 10), uint32(mtu), 0)
	if err != nil {
		tunHandler.Close()
		return fmt.Errorf("tun fdbased open: %w", err)
	}

	tunStack, err := t2core.CreateStack(&t2core.Config{
		LinkEndpoint:     tunDev,
		TransportHandler: tunHandler,
	})
	if err != nil {
		tunDev.Close()
		e.tunFd.Store(-1)
		tunHandler.Close()
		return fmt.Errorf("tun create stack: %w", err)
	}

	e.tunMu.Lock()
	e.tunDevice = tunDev
	e.tunStack = tunStack
	e.tunHandler = tunHandler
	e.tunActive.Store(true)
	e.tunMu.Unlock()
	return nil
}

func (e *Engine) stopTunStack() {
	e.tunMu.Lock()
	st := e.tunStack
	dev := e.tunDevice
	hdl := e.tunHandler
	e.tunStack = nil
	e.tunDevice = nil
	e.tunHandler = nil
	e.tunActive.Store(false)
	e.tunMu.Unlock()

	// Strict gVisor contract: stop & wait for stack/dispatcher BEFORE closing the underlying tunFd!
	if st != nil {
		st.Close()
		st.Wait()
	}
	if dev != nil {
		dev.Close()
		e.tunFd.Store(-1)
	} else if fd := e.tunFd.Swap(-1); fd > 0 {
		_ = syscall.Close(int(fd))
	}
	if hdl != nil {
		hdl.Close()
	}
}

func (e *Engine) markFailed(errMsg, transportMsg string) {
	e.warpReady.Store(false)
	e.psiphonReady.Store(false)
	e.proxyReady.Store(false)
	e.lastError.Store(errMsg)
	e.activeTransport.Store(transportMsg)
	e.connectState.Store("failed")
}

func (e *Engine) markConnected(transportMsg string, isWarp bool) {
	if !e.running.Load() {
		return
	}
	if isWarp {
		e.warpReady.Store(true)
	}
	e.proxyReady.Store(true)
	e.lastError.Store("")
	e.activeTransport.Store(transportMsg)
	e.connectState.Store("connected")
}

// verifyXrayConnectivity dials through local Xray SOCKS5 and verifies real end-to-end HTTP or TLS data transfer.
func (e *Engine) verifyXrayConnectivity() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	targets := []struct {
		host string
		port uint16
		sni  string
	}{
		{"cp.cloudflare.com", 80, ""},
		{"www.gstatic.com", 80, ""},
		{"1.1.1.1", 443, "cloudflare-dns.com"},
		{"8.8.8.8", 443, "dns.google"},
	}

	attempt := 0
	for e.running.Load() && time.Now().Before(deadline) {
		tgt := targets[attempt%len(targets)]
		attempt++
		start := time.Now()
		stepTimeout := time.Until(deadline)
		if stepTimeout > 6500*time.Millisecond {
			stepTimeout = 6500 * time.Millisecond
		}
		if dialErr := probeSocks5Target(e.profile.LocalSocksAddr, tgt.host, tgt.port, tgt.sni, stepTimeout); dialErr == nil {
			ms := time.Since(start).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			e.markConnected(fmt.Sprintf("V2Ray متصل (%dms)", ms), false)
			return
		}
		select {
		case <-e.stopCh:
			return
		case <-time.After(450 * time.Millisecond):
		}
	}

	if e.running.Load() {
		e.markFailed(
			fmt.Sprintf("اتصال V2Ray برقرار نشد یا داده‌ای دریافت نشد (تایم‌اوت %d ثانیه). لطفاً صحت کانفیگ یا حالت شبکه را بررسی کنید.", e.timeoutSec),
			"اتصال V2Ray ناموفق",
		)
	}
}

// TestProxyDelayJSON spins up an isolated ephemeral Xray-core instance and probes real end-to-end delay in milliseconds.
func TestProxyDelayJSON(profileJSON string) string {
	type delayResp struct {
		Ok      bool   `json:"ok"`
		DelayMs int64  `json:"delay_ms"`
		Error   string `json:"error"`
	}
	encodeResp := func(ok bool, ms int64, errStr string) string {
		b, _ := json.Marshal(delayResp{Ok: ok, DelayMs: ms, Error: errStr})
		return string(b)
	}

	var rawXray string
	var wrapper struct {
		XrayConfigJSON string `json:"xray_config_json"`
	}
	if err := json.Unmarshal([]byte(profileJSON), &wrapper); err == nil && strings.TrimSpace(wrapper.XrayConfigJSON) != "" {
		rawXray = wrapper.XrayConfigJSON
	} else {
		rawXray = profileJSON
	}
	if strings.TrimSpace(rawXray) == "" {
		return encodeResp(false, -1, "empty xray config")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return encodeResp(false, -1, err.Error())
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	prepared := prepareXrayConfigForEngine(rawXray, port)
	xcfg, err := xraycore.LoadConfig("json", strings.NewReader(prepared))
	if err != nil {
		return encodeResp(false, -1, err.Error())
	}
	xsrv, err := xraycore.New(xcfg)
	if err != nil {
		return encodeResp(false, -1, err.Error())
	}
	if err := xsrv.Start(); err != nil {
		_ = xsrv.Close()
		return encodeResp(false, -1, err.Error())
	}
	defer func() { _ = xsrv.Close() }()

	socksAddr := fmt.Sprintf("127.0.0.1:%d", port)
	start := time.Now()
	if pErr := probeSocks5Target(socksAddr, "cp.cloudflare.com", 80, "", 6*time.Second); pErr == nil {
		ms := time.Since(start).Milliseconds()
		if ms < 1 {
			ms = 1
		}
		return encodeResp(true, ms, "")
	}
	start2 := time.Now()
	if pErr := probeSocks5Target(socksAddr, "1.1.1.1", 443, "cloudflare-dns.com", 5500*time.Millisecond); pErr == nil {
		ms := time.Since(start2).Milliseconds()
		if ms < 1 {
			ms = 1
		}
		return encodeResp(true, ms, "")
	} else {
		return encodeResp(false, -1, pErr.Error())
	}
}

func prepareXrayConfigForEngine(rawJSON string, overridePort int) string {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &cfg); err != nil {
		return rawJSON
	}

	if overridePort > 0 {
		if inbounds, ok := cfg["inbounds"].([]any); ok && len(inbounds) > 0 {
			if firstIn, ok := inbounds[0].(map[string]any); ok {
				firstIn["listen"] = "127.0.0.1"
				firstIn["port"] = overridePort
			}
		}
	}

	primaryTag := "proxy"
	serverHosts := make([]string, 0, 2)
	if outbounds, ok := cfg["outbounds"].([]any); ok {
		for _, obRaw := range outbounds {
			ob, ok := obRaw.(map[string]any)
			if !ok {
				continue
			}
			tag, _ := ob["tag"].(string)
			proto, _ := ob["protocol"].(string)
			if proto != "freedom" && proto != "blackhole" && proto != "dns" && tag != "" {
				if primaryTag == "proxy" && tag != "proxy" {
					primaryTag = tag
				} else if tag == "proxy" {
					primaryTag = "proxy"
				}
			}
			settings, _ := ob["settings"].(map[string]any)
			if settings == nil {
				continue
			}
			extractAddr := func(v any) {
				if m, ok := v.(map[string]any); ok {
					if a, ok := m["address"].(string); ok && a != "" {
						serverHosts = append(serverHosts, a)
					}
					if ep, ok := m["endpoint"].(string); ok && ep != "" {
						h, _, splitErr := net.SplitHostPort(ep)
						if splitErr == nil && h != "" {
							serverHosts = append(serverHosts, h)
						}
					}
				}
			}
			if vnext, ok := settings["vnext"].([]any); ok {
				for _, item := range vnext {
					extractAddr(item)
				}
			}
			if servers, ok := settings["servers"].([]any); ok {
				for _, item := range servers {
					extractAddr(item)
				}
			}
			if peers, ok := settings["peers"].([]any); ok {
				for _, item := range peers {
					extractAddr(item)
				}
			}
		}
	}

	if len(serverHosts) > 0 {
		dnsMap, _ := cfg["dns"].(map[string]any)
		if dnsMap == nil {
			dnsMap = map[string]any{"queryStrategy": "UseIPv4", "servers": []any{"1.1.1.1", "8.8.8.8"}}
			cfg["dns"] = dnsMap
		}
		if _, exists := dnsMap["tag"]; !exists {
			dnsMap["tag"] = "dns-internal"
		}
		hostsMap, _ := dnsMap["hosts"].(map[string]any)
		if hostsMap == nil {
			hostsMap = map[string]any{}
		}
		for _, h := range serverHosts {
			clean := strings.Trim(strings.TrimSpace(h), "[]")
			if clean == "" || net.ParseIP(clean) != nil {
				continue
			}
			if _, already := hostsMap[clean]; already {
				continue
			}
			if resolvedIP := resolveHostnameIPv4WithFallback(clean); resolvedIP != "" {
				hostsMap[clean] = resolvedIP
			}
		}
		if len(hostsMap) > 0 {
			dnsMap["hosts"] = hostsMap
		}
	}

	routingMap, _ := cfg["routing"].(map[string]any)
	if routingMap == nil {
		routingMap = map[string]any{"domainStrategy": "IPIfNonMatch", "rules": []any{}}
		cfg["routing"] = routingMap
	}
	rulesList, _ := routingMap["rules"].([]any)
	hasDnsInternalRule := false
	hasCatchAllProxy := false
	for _, rRaw := range rulesList {
		rMap, ok := rRaw.(map[string]any)
		if !ok {
			continue
		}
		if inTags, ok := rMap["inboundTag"].([]any); ok {
			for _, it := range inTags {
				if it == "dns-internal" {
					hasDnsInternalRule = true
				}
			}
		}
		if nw, ok := rMap["network"].(string); ok && nw == "tcp,udp" && rMap["port"] == nil && rMap["inboundTag"] == nil && rMap["ip"] == nil && rMap["domain"] == nil {
			hasCatchAllProxy = true
		}
	}
	if !hasDnsInternalRule {
		rulesList = append([]any{map[string]any{
			"type":        "field",
			"inboundTag":  []any{"dns-internal"},
			"outboundTag": primaryTag,
		}}, rulesList...)
	}
	if !hasCatchAllProxy {
		rulesList = append(rulesList, map[string]any{
			"type":        "field",
			"network":     "tcp,udp",
			"outboundTag": primaryTag,
		})
	}
	routingMap["rules"] = rulesList

	outBytes, err := json.Marshal(cfg)
	if err != nil {
		return rawJSON
	}
	return string(outBytes)
}

func resolveHostnameIPv4WithFallback(host string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host); err == nil && len(ips) > 0 {
		return ips[0].String()
	}
	q := buildDNSQueryPacket(host, 1)
	if q != nil {
		tmpEng := &Engine{httpClient: newFragmentedHTTPClient(5)}
		if resp, err := tmpEng.resolveViaDoH(q); err == nil {
			if ip := extractFirstARecord(resp); ip != "" {
				return ip
			}
		}
	}
	return ""
}

func buildDNSQueryPacket(domain string, qtype uint16) []byte {
	labels := strings.Split(strings.TrimSuffix(domain, "."), ".")
	if len(labels) == 0 {
		return nil
	}
	var buf bytes.Buffer
	buf.Write([]byte{0x42, 0x19, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, lb := range labels {
		if len(lb) == 0 || len(lb) > 63 {
			return nil
		}
		buf.WriteByte(byte(len(lb)))
		buf.WriteString(lb)
	}
	buf.WriteByte(0x00)
	_ = binary.Write(&buf, binary.BigEndian, qtype)
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))
	return buf.Bytes()
}

func extractFirstARecord(pkt []byte) string {
	if len(pkt) < 12 {
		return ""
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	skipName := func(p int) (int, bool) {
		for steps := 0; steps < 64 && p < len(pkt); steps++ {
			l := int(pkt[p])
			if l == 0 {
				return p + 1, true
			}
			if l&0xc0 == 0xc0 {
				if p+1 >= len(pkt) {
					return 0, false
				}
				return p + 2, true
			}
			p += 1 + l
		}
		return 0, false
	}
	for i := 0; i < qdCount; i++ {
		var ok bool
		off, ok = skipName(off)
		if !ok || off+4 > len(pkt) {
			return ""
		}
		off += 4
	}
	for i := 0; i < anCount; i++ {
		var ok bool
		off, ok = skipName(off)
		if !ok || off+10 > len(pkt) {
			return ""
		}
		rtype := binary.BigEndian.Uint16(pkt[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			return ""
		}
		if rtype == 1 && rdlen == 4 {
			return net.IP(pkt[off : off+4]).String()
		}
		off += rdlen
	}
	return ""
}

func (e *Engine) verifyDnsSession() {
	defer func() { _ = recover() }()
	e.activeTransport.Store("در حال تست تونل DNS مخصوص تلگرام...")
	dnsQuery := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		10, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := e.resolveViaDoH(dnsQuery); err == nil {
		e.markConnected("تونل DNS متصل (فقط تلگرام)", false)
		return
	}
	if _, err := e.resolveViaUDPResolvers(dnsQuery); err == nil {
		e.markConnected("تونل DNS (UDP 53) متصل (فقط تلگرام)", false)
		return
	}
	e.markFailed("هیچ‌کدام از ریزالورهای DNS پاسخ ندادند؛ اینترنت یا ریزالورها را بررسی کنید.", "DNS در دسترس نیست")
}

// startPsiphonSession connects Psiphon using user SSH/OSSH/Conduit/CDN-Fronting settings or built-in free multi-transport.
func (e *Engine) startPsiphonSession() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	mode := strings.ToLower(strings.TrimSpace(e.profile.PsiphonMode))
	if mode == "" {
		mode = "auto"
	}
	directProto := strings.ToLower(strings.TrimSpace(e.profile.PsiphonDirectProto))
	if directProto == "" {
		directProto = "auto"
	}
	cdnHost := strings.TrimSpace(e.profile.PsiphonCdnHost)
	if cdnHost == "" {
		cdnHost = strings.TrimSpace(e.profile.Sni)
	}
	if cdnHost == "" {
		cdnHost = "cloudflare-dns.com"
	}

	e.activeTransport.Store(fmt.Sprintf("Psiphon (%s/%s): در حال برقراری تونل...", mode, directProto))

	ep := strings.TrimSpace(e.profile.Endpoint)
	sshUser := strings.TrimSpace(e.profile.PsiphonSshUser)
	sshPass := strings.TrimSpace(e.profile.PsiphonSshPass)
	if ep != "" && sshUser != "" && (mode == "direct" || mode == "auto" || mode == "cdn-fronting") {
		e.activeTransport.Store(fmt.Sprintf("Psiphon SSH/OSSH (%s): در حال احراز هویت...", ep))
		client, err := e.dialPsiphonSSH(ep, sshUser, sshPass, directProto, cdnHost)
		if err == nil && client != nil {
			e.mu.Lock()
			if !e.running.Load() {
				e.mu.Unlock()
				_ = client.Close()
				return
			}
			e.sshClient = client
			e.mu.Unlock()
			e.psiphonReady.Store(true)
			e.markConnected(fmt.Sprintf("Psiphon متصل (%s · %s)", strings.ToUpper(directProto), ep), false)
			return
		}
		if mode == "direct" && (directProto == "ssh" || directProto == "ossh" || directProto == "tls-ossh") {
			errStr := "اتصال Psiphon SSH/OSSH ناموفق بود"
			if err != nil {
				errStr += ": " + err.Error()
			}
			e.markFailed(errStr, "خطای Psiphon SSH")
			return
		}
	}

	switch mode {
	case "cdn-fronting":
		e.activeTransport.Store("Psiphon CDN Fronting: در حال تست میزبان‌های پوششی...")
		if okEp := e.verifyCdnFrontingPool(cdnHost); okEp != "" {
			e.establishPsiphonFreeBackbone(deadline, "CDN-Fronting", okEp)
			return
		}
	case "conduit":
		e.activeTransport.Store("Psiphon Conduit: در حال جست‌وجوی رله اشتراکی...")
		e.establishPsiphonFreeBackbone(deadline, "Conduit", "")
		return
	default:
		label := "Direct-" + strings.ToUpper(directProto)
		if mode == "auto" {
			label = "Auto"
		}
		if directProto == "meek" {
			e.activeTransport.Store("Psiphon Meek/Fronting: در حال تست تونل HTTP پوششی...")
			if okEp := e.verifyCdnFrontingPool(cdnHost); okEp != "" {
				e.establishPsiphonFreeBackbone(deadline, "Meek", okEp)
				return
			}
		}
		e.establishPsiphonFreeBackbone(deadline, label, "")
		return
	}

	if e.running.Load() {
		e.markFailed(
			fmt.Sprintf("اتصال Psiphon (%s) تا %d ثانیه برقرار نشد؛ حالت Direct/CDN یا پروتکل دیگری را امتحان کنید.", mode, e.timeoutSec),
			"اتصال Psiphon ناموفق",
		)
	}
}

func (e *Engine) dialPsiphonSSH(endpoint, user, pass, directProto, cdnHost string) (*ssh.Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	d := &net.Dialer{Timeout: 9 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}

	var transport net.Conn = raw
	fragSize := e.profile.FragmentSize
	if fragSize == 0 && e.profile.Regime != "standard" {
		fragSize = 5
	}
	if fragSize > 0 {
		transport = &fragmentingConn{Conn: raw, fragSize: fragSize}
	}

	if directProto == "tls-ossh" {
		tConn := tls.Client(transport, &tls.Config{
			ServerName:         cdnHost,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		if err := tConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		transport = tConn
	}

	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}
	cc, chans, reqs, err := ssh.NewClientConn(transport, endpoint, sshCfg)
	if err != nil {
		_ = transport.Close()
		return nil, err
	}
	return ssh.NewClient(cc, chans, reqs), nil
}

func (e *Engine) verifyCdnFrontingPool(cdnHost string) string {
	for _, ipPort := range defaultCdnFrontingIps {
		if !e.running.Load() {
			return ""
		}
		d := &net.Dialer{Timeout: 4 * time.Second}
		raw, err := d.Dial("tcp", ipPort)
		if err != nil {
			continue
		}
		var base net.Conn = raw
		if e.profile.FragmentSize > 0 {
			base = &fragmentingConn{Conn: raw, fragSize: e.profile.FragmentSize}
		}
		tConn := tls.Client(base, &tls.Config{
			ServerName: cdnHost,
			MinVersion: tls.VersionTLS12,
		})
		_ = tConn.SetDeadline(time.Now().Add(4 * time.Second))
		if err := tConn.Handshake(); err == nil {
			_ = tConn.Close()
			return ipPort
		}
		_ = raw.Close()
	}
	return ""
}

// establishPsiphonFreeBackbone runs Psiphon Tunnel Core completely standalone without Cloudflare WARP.
func (e *Engine) establishPsiphonFreeBackbone(deadline time.Time, modeLabel string, _ string) {
	defer func() { _ = recover() }()
	bridgeLn, bridgeAddrPort, err := startDirectSocks5Bridge(e.profile.FragmentSize, e.stopCh)
	if err != nil {
		if e.running.Load() {
			e.markFailed("خطا در آماده‌سازی مسیر مستقیم Psiphon: "+err.Error(), "خطای Psiphon")
		}
		return
	}
	e.mu.Lock()
	if !e.running.Load() {
		e.mu.Unlock()
		_ = bridgeLn.Close()
		return
	}
	e.psiphonBridgeLn = bridgeLn
	e.mu.Unlock()

	psiphonAddrPort, err := allocateFreeLoopbackAddrPort()
	if err != nil {
		if e.running.Load() {
			e.markFailed("خطا در تخصیص پورت داخلی Psiphon: "+err.Error(), "خطای Psiphon")
		}
		return
	}

	dataDir := strings.TrimSpace(e.profile.PsiphonDataDir)
	if dataDir == "" {
		dataDir = filepath.Join(os.TempDir(), "ramvpn-psiphon")
	}
	if mkErr := os.MkdirAll(dataDir, 0o700); mkErr != nil {
		if e.running.Load() {
			e.markFailed("عدم دسترسی به پوشه ذخیره Psiphon: "+mkErr.Error(), "خطای حافظه Psiphon")
		}
		return
	}

	country := strings.ToUpper(strings.TrimSpace(e.profile.PsiphonRegion))
	if country == "AUTO" {
		country = ""
	}

	pCtx, pCancel := context.WithCancel(context.Background())
	e.mu.Lock()
	if !e.running.Load() {
		e.mu.Unlock()
		pCancel()
		_ = bridgeLn.Close()
		return
	}
	e.psiphonCancel = pCancel
	e.mu.Unlock()

	runErrCh := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				select {
				case runErrCh <- fmt.Errorf("psiphon panic: %v", r):
				default:
				}
			}
		}()
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		runErrCh <- wpPsiphon.RunPsiphon(pCtx, logger, bridgeAddrPort, dataDir, psiphonAddrPort, country)
	}()

	psiphonAddrStr := psiphonAddrPort.String()
	e.activeTransport.Store(fmt.Sprintf("Psiphon (%s): در حال مذاکره با شبکه سایفون...", modeLabel))

	for e.running.Load() && time.Now().Before(deadline) {
		select {
		case <-e.stopCh:
			pCancel()
			return
		case rErr := <-runErrCh:
			if e.running.Load() {
				msg := "هسته Psiphon متوقف شد"
				if rErr != nil {
					msg += ": " + rErr.Error()
				}
				e.markFailed(msg, "اتصال Psiphon ناموفق")
			}
			return
		default:
		}

		stepBudget := 3500 * time.Millisecond
		if rem := time.Until(deadline); rem < stepBudget {
			stepBudget = rem
		}
		if probeErr := probeSocks5Target(psiphonAddrStr, "cp.cloudflare.com", 80, "", stepBudget); probeErr == nil {
			e.mu.Lock()
			e.psiphonSocksAddr = psiphonAddrStr
			e.mu.Unlock()
			e.psiphonReady.Store(true)
			e.markConnected(fmt.Sprintf("Psiphon متصل (%s · مستقل)", modeLabel), false)
			return
		}
		select {
		case <-e.stopCh:
			pCancel()
			return
		case <-time.After(450 * time.Millisecond):
		}
	}

	pCancel()
	if e.running.Load() {
		e.markFailed(
			fmt.Sprintf("اتصال Psiphon (%s) تا %d ثانیه برقرار نشد؛ لطفاً کشور یا حالت دیگری را امتحان کنید.", modeLabel, e.timeoutSec),
			"اتصال Psiphon ناموفق",
		)
	}
}

func allocateFreeLoopbackAddrPort() (netip.AddrPort, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return netip.AddrPort{}, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port)), nil
}

// startDirectSocks5Bridge serves a minimal direct TCP SOCKS5 relay for standalone Psiphon (zero WARP).
func startDirectSocks5Bridge(fragSize int, stopCh <-chan struct{}) (net.Listener, netip.AddrPort, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(tcpAddr.Port))

	go func() {
		defer func() { _ = recover() }()
		for {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-stopCh:
					return
				default:
					return
				}
			}
			go serveDirectSocks5Conn(c, fragSize)
		}
	}()
	return ln, ap, nil
}

func serveDirectSocks5Conn(c net.Conn, fragSize int) {
	defer func() { _ = recover() }()
	defer c.Close()
	buf := make([]byte, 512)
	if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 0x05 {
		return
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(c, buf[:nMethods]); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00})
	if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 0x01 {
		return
	}
	var host string
	switch buf[3] {
	case 0x01:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		dLen := int(buf[0])
		if _, err := io.ReadFull(c, buf[:dLen]); err != nil {
			return
		}
		host = string(buf[:dLen])
	case 0x04:
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])
	remote, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 9*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var dst net.Conn = remote
	if fragSize > 0 {
		dst = &fragmentingConn{Conn: remote, fragSize: fragSize}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(dst, c); _ = dst.Close() }()
	go func() { defer wg.Done(); _, _ = io.Copy(c, dst); _ = c.Close() }()
	wg.Wait()
}

func dialViaSocks5(socksAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	pInt, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = c.Close()
		return nil, err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(c, authResp[:]); err != nil || authResp[0] != 0x05 || authResp[1] != 0x00 {
		_ = c.Close()
		return nil, errors.New("socks5 auth rejected")
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(pInt>>8), byte(pInt&0xff))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	var resp [4]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil || resp[1] != 0x00 {
		_ = c.Close()
		return nil, errors.New("socks5 connect failed")
	}
	switch resp[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, c, 6)
	case 0x04:
		_, _ = io.CopyN(io.Discard, c, 18)
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err == nil {
			_, _ = io.CopyN(io.Discard, c, int64(l[0])+2)
		}
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func probeSocks5Target(socksAddr, host string, port uint16, sni string, timeout time.Duration) error {
	c, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(c, authResp[:]); err != nil || authResp[0] != 0x05 || authResp[1] != 0x00 {
		return errors.New("socks5 auth failed")
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := c.Write(req); err != nil {
		return err
	}

	var connResp [4]byte
	if _, err := io.ReadFull(c, connResp[:]); err != nil {
		return err
	}
	if connResp[1] != 0x00 {
		return fmt.Errorf("socks5 connect error code %d", connResp[1])
	}
	switch connResp[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, c, 6)
	case 0x04:
		_, _ = io.CopyN(io.Discard, c, 18)
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err == nil {
			_, _ = io.CopyN(io.Discard, c, int64(l[0])+2)
		}
	}

	if port == 80 {
		httpReq := fmt.Sprintf("HEAD /generate_204 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		if _, err := c.Write([]byte(httpReq)); err != nil {
			return err
		}
		var first [12]byte
		if _, err := io.ReadFull(c, first[:]); err != nil {
			return err
		}
		if !bytes.HasPrefix(first[:], []byte("HTTP/")) {
			return errors.New("invalid http response through proxy")
		}
		return nil
	}

	serverName := sni
	if serverName == "" {
		serverName = host
	}
	tConn := tls.Client(c, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	hCtx, hCancel := context.WithTimeout(context.Background(), timeout)
	defer hCancel()
	return tConn.HandshakeContext(hCtx)
}

type warpProbeWin struct {
	ep    string
	trick string
	dev   *wpDevice.Device
	net   *safeNet
}

func (e *Engine) probeWarpEndpointWithTrick(
	ctx context.Context,
	ep string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	trick string,
	mtu int,
	keepalive int,
) (*warpProbeWin, error) {
	tunDev, tnet, err := createSafeNetTun(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtu,
	)
	if err != nil {
		return nil, err
	}

	bind := newSafeWarpBind()
	dev := wpDevice.NewDevice(tunDev, bind, wpDevice.NewLogger(wpDevice.LogLevelSilent, ""))

	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=%d\ntrick=%s\nreserved=%d,%d,%d\n",
		privHex,
		peerHex,
		ep,
		keepalive,
		trick,
		reservedBytes[0], reservedBytes[1], reservedBytes[2],
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.BindClose()
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.BindClose()
		dev.Close()
		return nil, err
	}

	probeCtx, probeCancel := context.WithCancel(ctx)
	probeDone := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				probeDone <- fmt.Errorf("probe panic: %v", r)
			}
		}()
		probeDone <- probeNetstackTLS(probeCtx, tnet)
	}()

	select {
	case err := <-probeDone:
		probeCancel()
		if err == nil {
			return &warpProbeWin{ep: ep, trick: trick, dev: dev, net: tnet}, nil
		}
		dev.BindClose()
		dev.Close()
		return nil, err
	case <-ctx.Done():
		probeCancel()
		dev.BindClose()
		dev.Close()
		select {
		case <-probeDone:
		case <-time.After(150 * time.Millisecond):
		}
		return nil, ctx.Err()
	}
}

// startWarpUDPForwarder forwards local UDP WireGuard packets through an outer WARP safeNet without blocking leaks.
func startWarpUDPForwarder(ctx context.Context, dest string, outerNet *safeNet, mtu int) (netip.AddrPort, error) {
	destAddr, err := net.ResolveUDPAddr("udp", dest)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if ip4 := destAddr.IP.To4(); ip4 != nil {
		destAddr = &net.UDPAddr{IP: ip4, Port: destAddr.Port, Zone: destAddr.Zone}
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return netip.AddrPort{}, err
	}
	rconn, err := outerNet.DialUDP(nil, destAddr)
	if err != nil {
		_ = listener.Close()
		return netip.AddrPort{}, err
	}

	var clientAddr atomic.Pointer[net.UDPAddr]
	go func() {
		<-ctx.Done()
		_ = listener.Close()
		_ = rconn.Close()
	}()

	go func() {
		defer func() { _ = recover() }()
		buf := make([]byte, mtu+128)
		for ctx.Err() == nil {
			n, cAddr, rErr := listener.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if cAddr != nil {
				cp := *cAddr
				clientAddr.Store(&cp)
			}
			// rconn is connected to destAddr via unmapped AddrPort; calling Write skips gonet's WriteTo IPv6 slice ambiguity.
			if _, wErr := rconn.Write(buf[:n]); wErr != nil {
				if ctx.Err() != nil {
					return
				}
			}
		}
	}()

	go func() {
		defer func() { _ = recover() }()
		buf := make([]byte, mtu+128)
		for ctx.Err() == nil {
			n, _, rErr := rconn.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if ca := clientAddr.Load(); ca != nil {
				_, _ = listener.WriteToUDP(buf[:n], ca)
			}
		}
	}()

	return listener.LocalAddr().(*net.UDPAddr).AddrPort(), nil
}

func probeNetstackTLS(ctx context.Context, tnet *safeNet) error {
	if tnet == nil {
		return errors.New("nil netstack")
	}
	subBudget := func() time.Duration {
		d := 3000 * time.Millisecond
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem < d {
				d = rem
			}
		}
		if d < 500*time.Millisecond {
			d = 500 * time.Millisecond
		}
		return d
	}

	var lastErr error
	for _, tgt := range []string{"1.1.1.1:443", "1.0.0.1:443"} {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sCtx, sCancel := context.WithTimeout(ctx, subBudget())
		c, dErr := tnet.DialContext(sCtx, "tcp", tgt)
		if dErr != nil {
			sCancel()
			lastErr = dErr
			continue
		}
		// Use default TLS config (including PQ X25519MLKEM768) so MTU blackholes are caught before marking connected.
		tConn := tls.Client(c, &tls.Config{
			ServerName:         "cloudflare-dns.com",
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		hErr := tConn.HandshakeContext(sCtx)
		_ = tConn.Close()
		sCancel()
		if hErr == nil {
			return nil
		}
		lastErr = hErr
	}

	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return lastErr
}

func (e *Engine) startWarpSession() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	isInWarp := strings.EqualFold(strings.TrimSpace(e.profile.WarpMode), "warp-in-warp") ||
		strings.EqualFold(strings.TrimSpace(e.profile.WarpMode), "gool")

	privB64 := strings.TrimSpace(e.profile.WarpPrivateKey)
	peerPubB64 := strings.TrimSpace(e.profile.WarpPeerPublicKey)
	if peerPubB64 == "" {
		peerPubB64 = defaultWarpPeerPubKey
	}
	reservedBytes := [3]byte{}
	if len(e.profile.WarpReserved) >= 3 {
		reservedBytes = [3]byte{
			byte(e.profile.WarpReserved[0] & 0xff),
			byte(e.profile.WarpReserved[1] & 0xff),
			byte(e.profile.WarpReserved[2] & 0xff),
		}
	}
	localIPStr := strings.TrimSpace(strings.Split(e.profile.WarpLocalIP, "/")[0])
	if localIPStr == "" {
		localIPStr = "172.16.0.2"
	}

	needReg := privB64 == "" || (!e.profile.WarpRegOk && (reservedBytes[0]|reservedBytes[1]|reservedBytes[2]) == 0)
	if needReg {
		e.activeTransport.Store("در حال دریافت کلید WARP از کلودفلر...")
		acct := registerWarpAccount(nil)
		if !acct.RegistrationOk && privB64 == "" {
			e.markFailed("ثبت‌نام WARP با کلودفلر برقرار نشد؛ اتصال اینترنت را بررسی کنید.", "خطای ثبت‌نام WARP")
			return
		}
		if acct.PrivateKey != "" {
			privB64 = acct.PrivateKey
		}
		if acct.PeerPublicKey != "" {
			peerPubB64 = acct.PeerPublicKey
		}
		if len(acct.Reserved) >= 3 {
			reservedBytes = [3]byte{
				byte(acct.Reserved[0] & 0xff),
				byte(acct.Reserved[1] & 0xff),
				byte(acct.Reserved[2] & 0xff),
			}
		}
		if acct.IPv4 != "" {
			localIPStr = strings.Split(acct.IPv4, "/")[0]
		}
	}

	privRaw, err1 := base64.StdEncoding.DecodeString(privB64)
	peerRaw, err2 := base64.StdEncoding.DecodeString(peerPubB64)
	localAddr, err3 := netip.ParseAddr(localIPStr)
	if err1 != nil || len(privRaw) != 32 || err2 != nil || len(peerRaw) != 32 || err3 != nil {
		e.markFailed("کلید WARP نامعتبر است؛ یک‌بار کلید جدید بسازید.", "کلید WARP نامعتبر")
		return
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)

	savedEp := normalizeWarpEndpoint(e.profile.SavedWarpEndpoint)
	candidates := make([]string, 0, len(defaultWarpFallbackEndpoints)+3)
	seen := map[string]bool{}
	addCand := func(raw string) {
		nep := normalizeWarpEndpoint(raw)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			candidates = append(candidates, nep)
		}
	}

	addCand(savedEp)
	addCand(e.profile.Endpoint)
	for _, fb := range e.profile.WarpFallbacks {
		addCand(fb)
	}
	for _, def := range defaultWarpFallbackEndpoints {
		addCand(def)
	}

	isMci := strings.EqualFold(strings.TrimSpace(e.profile.Regime), "mci")
	// 1200B inner MTU + WireGuard/UDP overhead stays <= 1280B outer UDP (prevents PQ TLS blackholes on LTE/IPv6/carrier links).
	outerMTU := 1200
	keepalive := 25
	tricks := []string{"t0"}
	if isMci {
		keepalive = 5
		tricks = []string{"t2", "t1"}
	} else if e.profile.Regime == "severe" || e.profile.Regime == "blackout" {
		keepalive = 15
	}

	tryEstablishOuter := func(win *warpProbeWin) bool {
		if !e.running.Load() || win == nil {
			if win != nil && win.dev != nil {
				win.dev.BindClose()
				win.dev.Close()
			}
			return false
		}
		if isInWarp {
			if ok := e.establishInnerWarpAndActivate(deadline, win, privHex, peerHex, localAddr, reservedBytes, outerMTU, keepalive, candidates); ok {
				return true
			}
			return false
		}
		e.activateWarpWinner(win, nil, nil, privHex, peerHex, localAddr, reservedBytes, outerMTU, keepalive, candidates)
		return true
	}

	baseCtx := e.stopCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	if !isMci {
		// Classic fast WireGuard path for normal, severe, blackout (including outer hop of non-MCI WARP-in-WARP).
		// Step 1: Saved working IP first with standard fast WireGuard (t0).
		if savedEp != "" && e.running.Load() && time.Now().Before(deadline) {
			rem := time.Until(deadline)
			stepDur := 7 * time.Second
			if rem < stepDur {
				stepDur = rem
			}
			if stepDur >= 700*time.Millisecond {
				e.activeTransport.Store("در حال اتصال به آخرین IP موفق: " + savedEp)
				ctx, cancel := context.WithTimeout(baseCtx, stepDur)
				win, pErr := e.probeWarpEndpointWithTrick(ctx, savedEp, privHex, peerHex, localAddr, reservedBytes, "t0", outerMTU, keepalive)
				cancel()
				if pErr == nil && win != nil {
					if tryEstablishOuter(win) {
						return
					}
				}
			}
		}

		// Step 2: Classic 12-port parallel rotation with standard fast WireGuard (t0).
		for i := 0; i < len(candidates) && e.running.Load() && time.Now().Before(deadline); i += 3 {
			end := i + 3
			if end > len(candidates) {
				end = len(candidates)
			}
			batch := candidates[i:end]
			e.activeTransport.Store(fmt.Sprintf("در حال برقراری WARP (%s...)", batch[0]))
			stepBudget := 6 * time.Second
			if rem := time.Until(deadline); rem < stepBudget {
				stepBudget = rem
			}
			if stepBudget < 800*time.Millisecond {
				break
			}
			batchCtx, batchCancel := context.WithTimeout(baseCtx, stepBudget)
			winCh := make(chan *warpProbeWin, len(batch))
			var wg sync.WaitGroup
			for _, ep := range batch {
				wg.Add(1)
				go func(candidate string) {
					defer func() { _ = recover() }()
					defer wg.Done()
					w, err := e.probeWarpEndpointWithTrick(batchCtx, candidate, privHex, peerHex, localAddr, reservedBytes, "t0", outerMTU, keepalive)
					if err == nil && w != nil {
						select {
						case winCh <- w:
						default:
							w.dev.BindClose()
							w.dev.Close()
						}
					}
				}(ep)
			}
			go func() {
				wg.Wait()
				close(winCh)
			}()

			winner := <-winCh
			batchCancel()
			if winner != nil {
				go func() {
					for extra := range winCh {
						if extra != nil && extra.dev != nil {
							extra.dev.BindClose()
							extra.dev.Close()
						}
					}
				}()
				if tryEstablishOuter(winner) {
					return
				}
			}
		}

		// Step 3: Dynamic CIDR scan fallback ONLY if all 12 static endpoints failed.
		if e.running.Load() && time.Now().Before(deadline) {
			e.activeTransport.Store("اسکن کمکی رنج کلودفلر...")
			scanBudget := 8 * time.Second
			if rem := time.Until(deadline); rem < scanBudget {
				scanBudget = rem
			}
			if scanBudget >= 1500*time.Millisecond {
				scanCtx, scanCancel := context.WithTimeout(baseCtx, scanBudget)
				hits := scanWarpEndpointsParallel(scanCtx, privB64, peerPubB64, reservedBytes, nil, 4, 16, []string{"t0", "t2", "t1"})
				scanCancel()
				for _, hit := range hits {
					if !e.running.Load() || !time.Now().Before(deadline) {
						break
					}
					stepBudget := 13 * time.Second
					if hit.Trick == "t0" {
						stepBudget = 7 * time.Second
					}
					if rem := time.Until(deadline); rem < stepBudget {
						stepBudget = rem
					}
					if stepBudget < 800*time.Millisecond {
						break
					}
					pCtx, pCancel := context.WithTimeout(baseCtx, stepBudget)
					win, pErr := e.probeWarpEndpointWithTrick(pCtx, hit.Endpoint, privHex, peerHex, localAddr, reservedBytes, hit.Trick, outerMTU, keepalive)
					pCancel()
					if pErr == nil && win != nil {
						if tryEstablishOuter(win) {
							return
						}
					}
				}
			}
		}

		if e.running.Load() {
			e.markFailed(
				fmt.Sprintf("اتصال WARP برقرار نشد (تایم‌اوت %d ثانیه). با «اسکن و ذخیره IP تمیز» یک IP جدید پیدا کنید یا از Psiphon / V2Ray استفاده نمایید.", e.timeoutSec),
				"اتصال WARP ناموفق",
			)
		}
		return
	}

	// MCI (Hamrah-e-Aval) Anti-DPI path: t2 QUIC mimicry + t1 random burst + Keepalive 5s + MTU 1200 + live 55-port scan
	// Step 1: Test Saved Working IP first (13s per trick so 2-7.5s t2/t1 burst never gets cut off mid-handshake)
	if savedEp != "" && e.running.Load() && time.Now().Before(deadline) {
		savedDeadline := time.Now().Add(22 * time.Second)
		if deadline.Before(savedDeadline) {
			savedDeadline = deadline
		}
		e.activeTransport.Store("در حال اتصال به آخرین IP موفق (همراه اول): " + savedEp)
		for idx := 0; idx < len(tricks) && e.running.Load() && time.Now().Before(savedDeadline); idx++ {
			tr := tricks[idx]
			rem := time.Until(savedDeadline)
			stepDur := 13 * time.Second
			if rem < stepDur {
				stepDur = rem
			}
			if stepDur < 1200*time.Millisecond {
				break
			}
			ctx, cancel := context.WithTimeout(baseCtx, stepDur)
			win, pErr := e.probeWarpEndpointWithTrick(ctx, savedEp, privHex, peerHex, localAddr, reservedBytes, tr, outerMTU, keepalive)
			cancel()
			if pErr == nil && win != nil {
				if tryEstablishOuter(win) {
					return
				}
			}
			select {
			case <-e.stopCh:
				return
			case <-time.After(150 * time.Millisecond):
			}
		}
	}

	// Step 2: Live Noise+t1/t2 scan across Cloudflare WARP CIDRs & 55 WARP ports
	for round := 0; round < 2 && e.running.Load() && time.Now().Before(deadline); round++ {
		e.activeTransport.Store(fmt.Sprintf("اسکن زنده همراه اول t2/t1 روی ۵۵ پورت (مرحله %d از ۲)...", round+1))
		scanBudget := 9 * time.Second
		if rem := time.Until(deadline); rem < scanBudget {
			scanBudget = rem
		}
		if scanBudget < 1500*time.Millisecond {
			break
		}
		scanCtx, scanCancel := context.WithTimeout(baseCtx, scanBudget)
		var seeded []string
		if round == 0 {
			seeded = candidates
		}
		hits := scanWarpEndpointsParallel(scanCtx, privB64, peerPubB64, reservedBytes, seeded, 4, 18, tricks)
		scanCancel()

		for _, hit := range hits {
			if !e.running.Load() || !time.Now().Before(deadline) {
				break
			}
			e.activeTransport.Store(fmt.Sprintf("تست اتصال واقعی WARP روی %s (%dms)...", hit.Endpoint, hit.RttMs))
			order := []string{hit.Trick, "t2", "t1"}
			triedTrick := map[string]bool{}
			for _, tr := range order {
				if tr == "" || triedTrick[tr] {
					continue
				}
				triedTrick[tr] = true
				rem := time.Until(deadline)
				stepBudget := 13 * time.Second
				if rem < stepBudget {
					stepBudget = rem
				}
				if stepBudget < 1200*time.Millisecond {
					break
				}
				pCtx, pCancel := context.WithTimeout(baseCtx, stepBudget)
				win, pErr := e.probeWarpEndpointWithTrick(pCtx, hit.Endpoint, privHex, peerHex, localAddr, reservedBytes, tr, outerMTU, keepalive)
				pCancel()
				if pErr == nil && win != nil {
					candidates = append([]string{hit.Endpoint}, candidates...)
					if tryEstablishOuter(win) {
						return
					}
				}
			}
		}
	}

	// Step 3: Final parallel fallback across curated endpoints using full t2/t1 trick burst
	for i := 0; i < len(candidates) && e.running.Load() && time.Now().Before(deadline); i += 3 {
		end := i + 3
		if end > len(candidates) {
			end = len(candidates)
		}
		batch := candidates[i:end]
		e.activeTransport.Store(fmt.Sprintf("تلاش نهایی همراه اول با الگوی t2/t1 (%s...)", batch[0]))
		stepBudget := 13 * time.Second
		if rem := time.Until(deadline); rem < stepBudget {
			stepBudget = rem
		}
		if stepBudget < 1200*time.Millisecond {
			break
		}
		batchCtx, batchCancel := context.WithTimeout(baseCtx, stepBudget)
		winCh := make(chan *warpProbeWin, len(batch))
		var wg sync.WaitGroup
		for idx, ep := range batch {
			wg.Add(1)
			go func(candidate string, slot int) {
				defer func() { _ = recover() }()
				defer wg.Done()
				tr := tricks[slot%len(tricks)]
				w, err := e.probeWarpEndpointWithTrick(batchCtx, candidate, privHex, peerHex, localAddr, reservedBytes, tr, outerMTU, keepalive)
				if err == nil && w != nil {
					select {
					case winCh <- w:
					default:
						w.dev.BindClose()
						w.dev.Close()
					}
				}
			}(ep, idx)
		}
		go func() {
			wg.Wait()
			close(winCh)
		}()

		winner := <-winCh
		batchCancel()
		if winner != nil {
			go func() {
				for extra := range winCh {
					if extra != nil && extra.dev != nil {
						extra.dev.BindClose()
						extra.dev.Close()
					}
				}
			}()
			if tryEstablishOuter(winner) {
				return
			}
		}
	}

	if e.running.Load() {
		e.markFailed(
			fmt.Sprintf("اتصال WARP برقرار نشد (تایم‌اوت %d ثانیه). با «اسکن و ذخیره IP تمیز» یک IP جدید پیدا کنید یا از Psiphon / V2Ray استفاده نمایید.", e.timeoutSec),
			"اتصال WARP ناموفق",
		)
	}
}

func (e *Engine) establishInnerWarpAndActivate(
	deadline time.Time,
	outerWin *warpProbeWin,
	outerPrivHex string,
	outerPeerHex string,
	outerLocalAddr netip.Addr,
	outerReserved [3]byte,
	outerMTU int,
	keepalive int,
	candidates []string,
) bool {
	baseCtx := e.stopCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	e.activeTransport.Store("WARP in WARP: لایه اول متصل شد؛ ثبت نشست لایه دوم (آلمان/اروپا)...")
	innerPrivHex := outerPrivHex
	innerPeerHex := outerPeerHex
	innerLocalAddr := outerLocalAddr
	innerReserved := outerReserved

	// Enroll a dedicated secondary identity INSIDE outer WARP so Cloudflare routes a distinct second-hop session cleanly!
	acct2 := registerWarpAccount(outerWin.net)
	if acct2.RegistrationOk {
		if p2, err := base64.StdEncoding.DecodeString(acct2.PrivateKey); err == nil && len(p2) == 32 {
			innerPrivHex = hex.EncodeToString(p2)
		}
		if pk2, err := base64.StdEncoding.DecodeString(acct2.PeerPublicKey); err == nil && len(pk2) == 32 {
			innerPeerHex = hex.EncodeToString(pk2)
		}
		if addr2, err := netip.ParseAddr(strings.Split(acct2.IPv4, "/")[0]); err == nil {
			innerLocalAddr = addr2
		}
		if len(acct2.Reserved) >= 3 {
			innerReserved = [3]byte{
				byte(acct2.Reserved[0] & 0xff),
				byte(acct2.Reserved[1] & 0xff),
				byte(acct2.Reserved[2] & 0xff),
			}
		}
	}

	innerTargets := make([]string, 0, 5)
	if outerWin.ep != "" {
		innerTargets = append(innerTargets, outerWin.ep)
	}
	for _, base := range []string{"162.159.192.1:2408", "188.114.97.3:894", "162.159.195.1:4500", "162.159.193.1:500"} {
		if base != outerWin.ep {
			innerTargets = append(innerTargets, base)
		}
	}
	innerMTU := 1120
	if outerMTU >= 1280 {
		innerMTU = 1160
	}

	for _, targetEp := range innerTargets {
		if !e.running.Load() || !time.Now().Before(deadline) {
			break
		}
		fwdCtx, fwdCancel := context.WithCancel(baseCtx)
		localFwd, fErr := startWarpUDPForwarder(fwdCtx, targetEp, outerWin.net, outerMTU)
		if fErr != nil {
			fwdCancel()
			continue
		}
		rem := time.Until(deadline)
		stepBudget := 7000 * time.Millisecond
		if rem < stepBudget {
			stepBudget = rem
		}
		pCtx, pCancel := context.WithTimeout(baseCtx, stepBudget)
		innerWin, pErr := e.probeWarpEndpointWithTrick(
			pCtx,
			localFwd.String(),
			innerPrivHex,
			innerPeerHex,
			innerLocalAddr,
			innerReserved,
			"t0",
			innerMTU,
			20,
		)
		pCancel()
		if pErr == nil && innerWin != nil {
			innerWin.ep = outerWin.ep
			e.activateWarpWinner(innerWin, outerWin.dev, fwdCancel, outerPrivHex, outerPeerHex, outerLocalAddr, outerReserved, outerMTU, keepalive, candidates)
			return true
		}
		fwdCancel()
	}

	outerWin.dev.BindClose()
	outerWin.dev.Close()
	return false
}

func (e *Engine) getWgNet() *safeNet {
	e.warpMu.Lock()
	defer e.warpMu.Unlock()
	return e.wgNet
}

func (e *Engine) activateWarpWinner(
	win *warpProbeWin,
	outerDev *wpDevice.Device,
	fwdCancel context.CancelFunc,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	outerMTU int,
	keepalive int,
	candidates []string,
) {
	e.warpMu.Lock()
	if !e.running.Load() {
		e.warpMu.Unlock()
		win.dev.BindClose()
		win.dev.Close()
		if fwdCancel != nil {
			fwdCancel()
		}
		if outerDev != nil {
			outerDev.BindClose()
			outerDev.Close()
		}
		return
	}
	e.wgDevice = win.dev
	e.wgOuterDevice = outerDev
	e.wgNet = win.net
	e.warpForwardCancel = fwdCancel
	e.warpMu.Unlock()

	e.activeWarpEP.Store(win.ep)
	if outerDev != nil {
		e.markConnected(fmt.Sprintf("WARP in WARP متصل (%s · آلمان/اروپا)", win.ep), true)
	} else if win.trick == "t0" || win.trick == "" {
		e.markConnected(fmt.Sprintf("WARP متصل (%s)", win.ep), true)
	} else {
		e.markConnected(fmt.Sprintf("WARP متصل (%s · %s)", win.ep, strings.ToUpper(win.trick)), true)
	}
	go e.monitorWarpHealth(privHex, peerHex, localAddr, reservedBytes, outerMTU, keepalive, candidates)
}

// monitorWarpHealth detects carrier UDP session drops (common on MCI / Hamrah-e-Aval) and hot-swaps to a fresh port/endpoint.
func (e *Engine) monitorWarpHealth(
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	outerMTU int,
	keepalive int,
	candidates []string,
) {
	defer func() { _ = recover() }()
	fails := 0
	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()

	isInWarp := strings.EqualFold(strings.TrimSpace(e.profile.WarpMode), "warp-in-warp") ||
		strings.EqualFold(strings.TrimSpace(e.profile.WarpMode), "gool")
	isMci := strings.EqualFold(strings.TrimSpace(e.profile.Regime), "mci")
	recoveryTrick := "t0"
	recoveryBudget := 7500 * time.Millisecond
	if isMci {
		recoveryTrick = "t2"
		recoveryBudget = 13 * time.Second
	}

	for e.running.Load() {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
		}
		if !e.running.Load() {
			return
		}

		curNet := e.getWgNet()
		baseCtx := e.stopCtx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		ctx, cancel := context.WithTimeout(baseCtx, 4500*time.Millisecond)
		err := probeNetstackTLS(ctx, curNet)
		cancel()
		if !e.running.Load() {
			return
		}
		if err == nil {
			fails = 0
			continue
		}

		fails++
		if fails < 2 {
			continue
		}

		if isInWarp {
			if e.running.Load() {
				e.markFailed(
					"مسیر دو‌لایه WARP in WARP توسط اپراتور قطع شد؛ لطفاً مجدداً متصل شوید.",
					"قطع مسیر WARP in WARP",
				)
			}
			return
		}

		e.activeTransport.Store("بازیابی مسیر WARP (تست مجدد پورت/اندپوینت)...")
		recovered := false
		probePool := append(append([]string(nil), candidates...), generateRandomWarpEndpoints(8)...)
		for _, ep := range probePool {
			if !e.running.Load() {
				return
			}
			pCtx, pCancel := context.WithTimeout(baseCtx, recoveryBudget)
			win, pErr := e.probeWarpEndpointWithTrick(pCtx, ep, privHex, peerHex, localAddr, reservedBytes, recoveryTrick, outerMTU, keepalive)
			pCancel()
			if pErr == nil && win != nil {
				e.closeTrackedConns()
				e.warpMu.Lock()
				if !e.running.Load() {
					e.warpMu.Unlock()
					win.dev.BindClose()
					win.dev.Close()
					return
				}
				oldDev := e.wgDevice
				e.wgDevice = win.dev
				e.wgNet = win.net
				e.warpMu.Unlock()
				if oldDev != nil {
					oldDev.BindClose()
					oldDev.Close()
				}
				e.activeWarpEP.Store(win.ep)
				e.markConnected("WARP متصل ("+win.ep+")", true)
				fails = 0
				recovered = true
				break
			}
		}

		if !recovered && e.running.Load() {
			e.markFailed(
				"مسیر UDP وارپ توسط اپراتور مسدود یا قطع شد؛ لطفاً دوباره متصل شوید یا از Psiphon / V2Ray استفاده کنید.",
				"قطع مسیر WARP",
			)
			return
		}
	}
}

func normalizeWarpEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	if strings.HasSuffix(ep, ":443") {
		host := strings.TrimSuffix(ep, ":443")
		if host == "162.159.198.1" || host == "162.159.198.2" {
			return "162.159.192.1:2408"
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), "894")
	}
	return ep
}

func StopTunnel() {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	activeMu.Lock()
	eng := activeEngine
	activeEngine = nil
	activeMu.Unlock()
	if eng != nil {
		eng.Stop()
	}
}

func GetStatsJSON() string {
	activeMu.Lock()
	eng := activeEngine
	activeMu.Unlock()
	if eng == nil {
		return fmt.Sprintf(`{"running":false,"tun_active":false,"connect_state":"idle","warp_ready":false,"proxy_ready":false,"active_warp_endpoint":"","transport":"قطع","last_error":"","bytes_up":0,"bytes_down":0,"xray_version":%q}`, xraycore.Version())
	}
	tr, _ := eng.activeTransport.Load().(string)
	ep, _ := eng.activeWarpEP.Load().(string)
	lerr, _ := eng.lastError.Load().(string)
	cstate, _ := eng.connectState.Load().(string)
	if cstate == "" {
		cstate = "connecting"
	}

	snap := statistic.DefaultManager.Snapshot()
	up := int64(snap.UploadTotal) - eng.baseUp
	if up < 0 {
		up = 0
	}
	down := int64(snap.DownloadTotal) - eng.baseDown
	if down < 0 {
		down = 0
	}
	if manualUp := eng.bytesUp.Load(); manualUp > up {
		up = manualUp
	}
	if manualDown := eng.bytesDown.Load(); manualDown > down {
		down = manualDown
	}

	return fmt.Sprintf(
		`{"running":%t,"tun_active":%t,"connect_state":%q,"connect_timeout_sec":%d,"warp_ready":%t,"proxy_ready":%t,"active_warp_endpoint":%q,"transport":%q,"last_error":%q,"regime":%q,"warp_mode":%q,"bytes_up":%d,"bytes_down":%d,"xray_version":%q}`,
		eng.running.Load(),
		eng.tunActive.Load(),
		cstate,
		eng.timeoutSec,
		eng.warpReady.Load(),
		eng.proxyReady.Load(),
		ep,
		tr,
		lerr,
		eng.profile.Regime,
		eng.profile.WarpMode,
		up,
		down,
		xraycore.Version(),
	)
}

func (e *Engine) getSshClient() *ssh.Client {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sshClient
}

func (e *Engine) getPsiphonSocksAddr() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.psiphonSocksAddr
}

func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		defer func() { _ = recover() }()
		e.running.Store(false)
		e.warpReady.Store(false)
		e.psiphonReady.Store(false)
		e.proxyReady.Store(false)
		close(e.stopCh)
		if e.stopCancel != nil {
			e.stopCancel()
		}

		// 1. Stop tun2socks stack & Wait() BEFORE closing tunDevice/tunFd!
		e.stopTunStack()

		// 2. Close SOCKS listener & all tracked sockets BEFORE tearing down netstack/xray/psiphon!
		e.mu.Lock()
		pCancel := e.psiphonCancel
		e.psiphonCancel = nil
		pBridge := e.psiphonBridgeLn
		e.psiphonBridgeLn = nil
		e.psiphonSocksAddr = ""
		xsrv := e.xrayServer
		e.xrayServer = nil
		sshCli := e.sshClient
		e.sshClient = nil
		ln := e.listener
		e.listener = nil
		e.mu.Unlock()

		if ln != nil {
			_ = ln.Close()
		}
		e.closeTrackedConns()

		if pCancel != nil {
			pCancel()
		}
		if pBridge != nil {
			_ = pBridge.Close()
		}
		if xsrv != nil {
			_ = xsrv.Close()
		}
		if sshCli != nil {
			_ = sshCli.Close()
		}

		// 3. Close inner WARP, UDP forwarder, then outer WARP safely (safeNetTun never panics on Close!)
		e.warpMu.Lock()
		wgInner := e.wgDevice
		e.wgDevice = nil
		fwdCancel := e.warpForwardCancel
		e.warpForwardCancel = nil
		wgOuter := e.wgOuterDevice
		e.wgOuterDevice = nil
		e.wgNet = nil
		e.warpMu.Unlock()

		if wgInner != nil {
			wgInner.BindClose()
			wgInner.Close()
		}
		if fwdCancel != nil {
			fwdCancel()
		}
		if wgOuter != nil {
			wgOuter.BindClose()
			wgOuter.Close()
		}
	})
}

func (e *Engine) serveSocksLoop() {
	defer func() { _ = recover() }()
	for e.running.Load() {
		e.mu.Lock()
		ln := e.listener
		e.mu.Unlock()
		if ln == nil {
			return
		}
		conn, err := ln.Accept()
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
	defer func() { _ = recover() }()
	e.trackConn(conn)
	defer func() {
		e.untrackConn(conn)
		_ = conn.Close()
	}()

	buf := make([]byte, 512)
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
	cmd := buf[1]
	atyp := buf[3]

	var targetHost string
	switch atyp {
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
	case 0x04:
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return
		}
		targetHost = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])

	if cmd == 0x03 {
		e.handleUDPAssociate(conn)
		return
	}
	if cmd != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	targetAddr := net.JoinHostPort(targetHost, fmt.Sprintf("%d", port))

	if isDomesticDomain(targetHost, e.profile.DomesticSuffixes) {
		upstream, err := net.DialTimeout("tcp", targetAddr, 7*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		e.trackConn(upstream)
		defer func() {
			e.untrackConn(upstream)
			_ = upstream.Close()
		}()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		e.pipeBidirectional(conn, upstream)
		return
	}

	switch e.profile.Mode {
	case "warp":
		curNet := e.getWgNet()
		if curNet == nil || !e.warpReady.Load() {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		wgConn, err := curNet.DialContext(ctx, "tcp", targetAddr)
		cancel()
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		e.trackConn(wgConn)
		defer func() {
			e.untrackConn(wgConn)
			_ = wgConn.Close()
		}()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		e.pipeBidirectional(conn, wgConn)
		return

	case "psiphon":
		if !e.psiphonReady.Load() {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		if sshCli := e.getSshClient(); sshCli != nil {
			sConn, err := sshCli.Dial("tcp", targetAddr)
			if err != nil {
				_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			e.trackConn(sConn)
			defer func() {
				e.untrackConn(sConn)
				_ = sConn.Close()
			}()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			e.pipeBidirectional(conn, sConn)
			return
		}
		if pAddr := e.getPsiphonSocksAddr(); pAddr != "" {
			pConn, err := dialViaSocks5(pAddr, targetAddr, 12*time.Second)
			if err != nil {
				_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			e.trackConn(pConn)
			defer func() {
				e.untrackConn(pConn)
				_ = pConn.Close()
			}()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			e.pipeBidirectional(conn, pConn)
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return

	default:
		upstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		e.trackConn(upstream)
		defer func() {
			e.untrackConn(upstream)
			_ = upstream.Close()
		}()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		var dst net.Conn = upstream
		if e.profile.FragmentSize > 0 {
			dst = &fragmentingConn{Conn: upstream, fragSize: e.profile.FragmentSize}
		}
		e.pipeBidirectional(conn, dst)
	}
}

func (e *Engine) pipeBidirectional(client net.Conn, remote io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		buf := make([]byte, 16*1024)
		n, _ := io.CopyBuffer(remote, client, buf)
		e.bytesUp.Add(n)
		_ = remote.Close()
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		buf := make([]byte, 16*1024)
		n, _ := io.CopyBuffer(client, remote, buf)
		e.bytesDown.Add(n)
		_ = client.Close()
	}()
	wg.Wait()
}

func (e *Engine) handleUDPAssociate(ctrlConn net.Conn) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_, _ = ctrlConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	e.trackConn(udpConn)
	defer func() {
		e.untrackConn(udpConn)
		_ = udpConn.Close()
	}()

	localAddr := udpConn.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(localAddr.Port >> 8), byte(localAddr.Port & 0xff)}
	if _, err := ctrlConn.Write(reply); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, ctrlConn)
	}()

	go func() {
		select {
		case <-done:
		case <-e.stopCh:
		}
		_ = udpConn.Close()
	}()

	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[2] != 0x00 {
			continue
		}
		packetCopy := append([]byte(nil), buf[:n]...)
		go e.processUDPPacket(udpConn, clientAddr, packetCopy)
	}
}

func (e *Engine) processUDPPacket(udpConn *net.UDPConn, clientAddr *net.UDPAddr, pkt []byte) {
	defer func() { _ = recover() }()
	if !e.running.Load() {
		return
	}
	atyp := pkt[3]
	offset := 4
	var host string
	switch atyp {
	case 0x01:
		if len(pkt) < offset+4+2 {
			return
		}
		host = net.IP(pkt[offset : offset+4]).String()
		offset += 4
	case 0x03:
		if len(pkt) < offset+1 {
			return
		}
		dLen := int(pkt[offset])
		offset++
		if len(pkt) < offset+dLen+2 {
			return
		}
		host = string(pkt[offset : offset+dLen])
		offset += dLen
	case 0x04:
		if len(pkt) < offset+16+2 {
			return
		}
		host = net.IP(pkt[offset : offset+16]).String()
		offset += 16
	default:
		return
	}
	port := int(pkt[offset])<<8 | int(pkt[offset+1])
	offset += 2
	hdr := pkt[:offset]
	payload := pkt[offset:]
	e.bytesUp.Add(int64(len(payload)))

	curNet := e.getWgNet()
	if e.profile.Mode == "warp" && e.warpReady.Load() && curNet != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		wgUDP, err := curNet.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(port)))
		cancel()
		if err == nil {
			e.trackConn(wgUDP)
			defer func() {
				e.untrackConn(wgUDP)
				_ = wgUDP.Close()
			}()
			_ = wgUDP.SetDeadline(time.Now().Add(4 * time.Second))
			if _, wErr := wgUDP.Write(payload); wErr == nil {
				rbuf := make([]byte, 4096)
				if rn, rErr := wgUDP.Read(rbuf); rErr == nil && rn > 0 {
					e.bytesDown.Add(int64(rn))
					out := append(append([]byte(nil), hdr...), rbuf[:rn]...)
					_, _ = udpConn.WriteToUDP(out, clientAddr)
					return
				}
			}
		}
	}

	if port == 53 {
		if resp, err := e.resolveViaDoH(payload); err == nil && len(resp) > 0 {
			e.bytesDown.Add(int64(len(resp)))
			out := append(append([]byte(nil), hdr...), resp...)
			_, _ = udpConn.WriteToUDP(out, clientAddr)
			return
		}
		if resp, err := e.resolveViaUDPResolvers(payload); err == nil && len(resp) > 0 {
			e.bytesDown.Add(int64(len(resp)))
			out := append(append([]byte(nil), hdr...), resp...)
			_, _ = udpConn.WriteToUDP(out, clientAddr)
			return
		}
	}

	dstAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return
	}
	remote, err := net.DialUDP("udp", nil, dstAddr)
	if err != nil {
		return
	}
	e.trackConn(remote)
	defer func() {
		e.untrackConn(remote)
		_ = remote.Close()
	}()
	_ = remote.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := remote.Write(payload); err != nil {
		return
	}
	rbuf := make([]byte, 4096)
	rn, err := remote.Read(rbuf)
	if err != nil || rn <= 0 {
		return
	}
	e.bytesDown.Add(int64(rn))
	out := append(append([]byte(nil), hdr...), rbuf[:rn]...)
	_, _ = udpConn.WriteToUDP(out, clientAddr)
}

func (e *Engine) resolveViaUDPResolvers(query []byte) ([]byte, error) {
	if len(e.profile.Resolvers) == 0 {
		return nil, errors.New("no configured resolvers")
	}
	var lastErr error
	for _, r := range e.profile.Resolvers {
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(strings.TrimSpace(r), "53"))
		if err != nil {
			lastErr = err
			continue
		}
		c, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(2000 * time.Millisecond))
		_, err = c.Write(query)
		if err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		rbuf := make([]byte, 4096)
		rn, err := c.Read(rbuf)
		_ = c.Close()
		if err == nil && rn > 0 {
			return rbuf[:rn], nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (e *Engine) resolveViaDoH(query []byte) ([]byte, error) {
	endpoints := []string{
		"https://188.114.97.3/dns-query",
		"https://162.159.198.1/dns-query",
		"https://1.0.0.1/dns-query",
	}
	var lastErr error
	for _, endpoint := range endpoints {
		req, err := http.NewRequest("POST", endpoint, bytes.NewReader(query))
		if err != nil {
			lastErr = err
			continue
		}
		req.Host = "cloudflare-dns.com"
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := e.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && readErr == nil && len(body) > 0 {
			return body, nil
		}
		lastErr = fmt.Errorf("doh %s status %d", endpoint, resp.StatusCode)
	}
	return nil, lastErr
}

func (e *Engine) dialProxyOutbound(targetHost string, targetPort int) (net.Conn, error) {
	sni := e.profile.Sni
	if sni == "" {
		sni, _, _ = net.SplitHostPort(e.profile.Endpoint)
	}

	dialTLS := func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 7 * time.Second}
		raw, err := d.DialContext(ctx, network, e.profile.Endpoint)
		if err != nil {
			return nil, err
		}
		var base net.Conn = raw
		if e.profile.FragmentSize > 0 {
			base = &fragmentingConn{Conn: raw, fragSize: e.profile.FragmentSize}
		}
		if e.profile.ProxySecurity == "none" {
			return base, nil
		}
		tConn := tls.Client(base, &tls.Config{
			ServerName: sni,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		})
		if err := tConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return tConn, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()

	var transportConn net.Conn
	if strings.EqualFold(e.profile.ProxyNetwork, "ws") {
		path := e.profile.ProxyPath
		if path == "" {
			path = "/"
		}
		scheme := "wss"
		if e.profile.ProxySecurity == "none" {
			scheme = "ws"
		}
		dialer := websocket.Dialer{
			NetDialTLSContext: func(c context.Context, netw, addr string) (net.Conn, error) {
				return dialTLS(c, netw, addr)
			},
			NetDialContext: func(c context.Context, netw, addr string) (net.Conn, error) {
				return dialTLS(c, netw, addr)
			},
			HandshakeTimeout: 8 * time.Second,
		}
		hdr := http.Header{}
		hdr.Set("Host", sni)
		wsConn, _, err := dialer.DialContext(ctx, fmt.Sprintf("%s://%s%s", scheme, e.profile.Endpoint, path), hdr)
		if err != nil {
			return nil, err
		}
		transportConn = &wsNetConn{ws: wsConn}
	} else {
		var err error
		transportConn, err = dialTLS(ctx, "tcp", e.profile.Endpoint)
		if err != nil {
			return nil, err
		}
	}

	if e.profile.Mode == "trojan" {
		pass := e.profile.ProxyPassword
		if pass == "" {
			pass = e.profile.SharedSecret
		}
		sum := sha256.Sum224([]byte(pass))
		hashHex := hex.EncodeToString(sum[:])

		var pkt bytes.Buffer
		pkt.WriteString(hashHex)
		pkt.WriteString("\r\n")
		pkt.WriteByte(0x01)
		writeSocksAddr(&pkt, targetHost, targetPort)
		pkt.WriteString("\r\n")
		if _, err := transportConn.Write(pkt.Bytes()); err != nil {
			_ = transportConn.Close()
			return nil, err
		}
		return transportConn, nil
	}

	uuidHex := strings.ReplaceAll(strings.TrimSpace(e.profile.ProxyUuid), "-", "")
	if uuidHex == "" {
		uuidHex = strings.ReplaceAll(strings.TrimSpace(e.profile.SharedSecret), "-", "")
	}
	uuidBytes, err := hex.DecodeString(uuidHex)
	if err != nil || len(uuidBytes) != 16 {
		_ = transportConn.Close()
		return nil, errors.New("invalid vless uuid")
	}

	var pkt bytes.Buffer
	pkt.WriteByte(0x00)
	pkt.Write(uuidBytes)
	pkt.WriteByte(0x00)
	pkt.WriteByte(0x01)
	_ = binary.Write(&pkt, binary.BigEndian, uint16(targetPort))
	writeVlessAddr(&pkt, targetHost)

	if _, err := transportConn.Write(pkt.Bytes()); err != nil {
		_ = transportConn.Close()
		return nil, err
	}
	return &vlessRespConn{Conn: transportConn}, nil
}

func writeSocksAddr(buf *bytes.Buffer, host string, port int) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf.WriteByte(0x01)
			buf.Write(ip4)
		} else {
			buf.WriteByte(0x04)
			buf.Write(ip.To16())
		}
	} else {
		buf.WriteByte(0x03)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}
	_ = binary.Write(buf, binary.BigEndian, uint16(port))
}

func writeVlessAddr(buf *bytes.Buffer, host string) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf.WriteByte(0x01)
			buf.Write(ip4)
			return
		}
		buf.WriteByte(0x03)
		buf.Write(ip.To16())
		return
	}
	buf.WriteByte(0x02)
	buf.WriteByte(byte(len(host)))
	buf.WriteString(host)
}

type vlessRespConn struct {
	net.Conn
	headerRead bool
}

func (c *vlessRespConn) Read(p []byte) (int, error) {
	if !c.headerRead {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		if hdr[1] > 0 {
			addon := make([]byte, hdr[1])
			if _, err := io.ReadFull(c.Conn, addon); err != nil {
				return 0, err
			}
		}
		c.headerRead = true
	}
	return c.Conn.Read(p)
}

type wsNetConn struct {
	ws     *websocket.Conn
	reader io.Reader
	mu     sync.Mutex
}

func (w *wsNetConn) Read(p []byte) (int, error) {
	for {
		if w.reader == nil {
			_, r, err := w.ws.NextReader()
			if err != nil {
				return 0, err
			}
			w.reader = r
		}
		n, err := w.reader.Read(p)
		if err == io.EOF {
			w.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (w *wsNetConn) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsNetConn) Close() error                       { return w.ws.Close() }
func (w *wsNetConn) LocalAddr() net.Addr                { return w.ws.LocalAddr() }
func (w *wsNetConn) RemoteAddr() net.Addr               { return w.ws.RemoteAddr() }
func (w *wsNetConn) SetDeadline(t time.Time) error      { return nil }
func (w *wsNetConn) SetReadDeadline(t time.Time) error  { return w.ws.SetReadDeadline(t) }
func (w *wsNetConn) SetWriteDeadline(t time.Time) error { return w.ws.SetWriteDeadline(t) }

func isDomesticDomain(host string, suffixes []string) bool {
	if host == "127.0.0.1" || host == "localhost" {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(host))
	for _, s := range suffixes {
		if s != "" && strings.HasSuffix(low, strings.ToLower(s)) {
			return true
		}
	}
	return false
}
