package transport

import (
	"bufio"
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
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xjasonlyu/tun2socks/v2/engine"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	xraycore "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func init() {
	debug.SetMemoryLimit(96 << 20)
	debug.SetGCPercent(65)
}

// ClientProfile represents a parsed RAM VPN JSON configuration exported from Android.
type ClientProfile struct {
	Mode               string   `json:"mode"`
	Regime             string   `json:"regime"`
	Endpoint           string   `json:"endpoint"`
	SavedWarpEndpoint  string   `json:"saved_warp_endpoint"`
	WarpRegOk          bool     `json:"warp_registration_ok"`
	ConnectTimeoutSec  int      `json:"connect_timeout_sec"`
	Sni                string   `json:"sni"`
	MasqueSni          string   `json:"masque_sni"`
	MasqueDeepSni      bool     `json:"masque_deep_sni"`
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
	PsiphonCdnProto    string   `json:"psiphon_cdn_proto"`
	PsiphonRegion      string   `json:"psiphon_region"`
	PsiphonCdnHost     string   `json:"psiphon_cdn_host"`
	PsiphonCdnProvider string   `json:"psiphon_cdn_provider"`
	PsiphonCdnEdgeIps  string   `json:"psiphon_cdn_edge_ips"`
	PsiphonSshUser     string   `json:"psiphon_ssh_user"`
	PsiphonSshPass     string   `json:"psiphon_ssh_pass"`
	PsiphonDataDir     string   `json:"psiphon_data_dir"`
	PsiphonBeastMode    *bool    `json:"psiphon_beast_mode"`
	PsiphonBeastWorkers int      `json:"psiphon_beast_workers"`
	PsiphonDeepScan     bool     `json:"psiphon_deep_scan"`
	PsiphonViaAether    *bool    `json:"psiphon_via_aether"`
	PsiphonProxyEnabled bool     `json:"psiphon_proxy_enabled"`
	PsiphonProxyMode    string   `json:"psiphon_proxy_mode"`
	PsiphonProxyHost    string   `json:"psiphon_proxy_host"`
	PsiphonProxyPort    int      `json:"psiphon_proxy_port"`
	PsiphonProxyAuth    bool     `json:"psiphon_proxy_auth"`
	PsiphonProxyUser    string   `json:"psiphon_proxy_user"`
	PsiphonProxyPass    string   `json:"psiphon_proxy_pass"`
	PsiphonProxyDomain  string   `json:"psiphon_proxy_domain"`
	WarpDeepScan        bool     `json:"warp_deep_scan"`
	AetherScanMode      string   `json:"aether_scan_mode"`
	WarpIPMode          string   `json:"warp_ip_mode"`
	AetherCustomEnabled    bool     `json:"aether_custom_enabled"`
	AetherProto            string   `json:"aether_proto"`
	AetherTransport        string   `json:"aether_transport"`
	AetherH3Opener         string   `json:"aether_h3_opener"`
	AetherNat64Country     string   `json:"aether_nat64_country"`
	AetherHandshakeVia     string   `json:"aether_handshake_via"`
	AetherFastConnect      bool     `json:"aether_fast_connect"`
	TorViaAether           *bool    `json:"tor_via_aether"`
	TorTunnelType          string   `json:"tor_tunnel_type"`
	TorSocksPort           int      `json:"tor_socks_port"`
	TorControlPort         int      `json:"tor_control_port"`
	TorExitCountry         string   `json:"tor_exit_country"`
	TorBridges             string   `json:"tor_bridges"`
	TorCookiePath          string   `json:"tor_cookie_path"`
	AnyTlsURI              string   `json:"anytls_uri"`
	AnyTlsPassword         string   `json:"anytls_password"`
	AnyTlsALPN             string   `json:"anytls_alpn"`
	AnyTlsInsecure         bool     `json:"anytls_insecure"`
	SnellURI               string   `json:"snell_uri"`
	SnellPSK               string   `json:"snell_psk"`
	SnellVersion           int      `json:"snell_version"`
	SnellObfs              string   `json:"snell_obfs"`
	SnellObfsHost          string   `json:"snell_obfs_host"`
	SnellObfsURI           string   `json:"snell_obfs_uri"`
	SnellUserKey           string   `json:"snell_user_key"`
	Ikev2Host           string   `json:"ikev2_host"`
	Ikev2Port           int      `json:"ikev2_port"`
	Ikev2ServerIdentity string   `json:"ikev2_server_identity"`
	Ikev2User           string   `json:"ikev2_user"`
	Ikev2Pass           string   `json:"ikev2_pass"`
	Ikev2ViaAether      *bool    `json:"ikev2_via_aether"`
	Ikev2AutoCA         *bool    `json:"ikev2_auto_ca"`
	Ikev2CaHashesHex    string   `json:"ikev2_ca_hashes_hex"`
	FirefoxAccessToken  string   `json:"firefox_access_token"`
	FirefoxRefreshToken string   `json:"firefox_refresh_token"`
	FirefoxProxyPassJWT string   `json:"firefox_proxypass_jwt"`
	FirefoxRegion       string   `json:"firefox_region"`
	FirefoxProxyHost    string   `json:"firefox_proxy_host"`
	FirefoxTransport    string   `json:"firefox_transport"`
	ProxyViaWarpInWarp  bool     `json:"proxy_via_warp_in_warp"`
	WarpLocationHint    string   `json:"warp_location_hint"`
	KillSwitch          bool     `json:"kill_switch"`
	AdBlocker           bool     `json:"ad_blocker"`
	BypassIran          *bool    `json:"bypass_iran"`
	CustomDnsEnabled    bool     `json:"custom_dns_enabled"`
	CustomDns           string   `json:"custom_dns"`
	AiUnlockEnabled     bool     `json:"ai_unlock_enabled"`
	AiUnlockDns         string   `json:"ai_unlock_dns"`
	DnsEngine           string   `json:"dns_engine"`
	DnsDomain           string   `json:"dns_domain"`
	DnsPubKey           string   `json:"dns_pubkey"`
	DnsTransport        string   `json:"dns_transport"`
	DnsDoHUrl           string   `json:"dns_doh_url"`
	DnsTcpMode          string   `json:"dns_tcp_mode"`
	DnsDiscovery        *bool    `json:"dns_discovery"`
	DnsCountry          string   `json:"dns_country"`
	DnsResolverMode     string   `json:"dns_resolver_mode"`
	DnsRRSpread         int      `json:"dns_rr_spread"`
	DnsDnsttCompat      bool     `json:"dns_dnstt_compat"`
	DnsRecordType       string   `json:"dns_record_type"`
	DnsMaxQnameLen      int      `json:"dns_max_qname_len"`
	DnsMaxNumLabels     int      `json:"dns_max_num_labels"`
	DnsRPS              int      `json:"dns_rps"`
	DnsClientIDSize     int      `json:"dns_client_id_size"`
	DnsMaxAnswer        int      `json:"dns_max_answer"`
	DnsSafeQName        int      `json:"dns_safe_qname"`
	DnsIdleTimeoutSec   int      `json:"dns_idle_timeout_sec"`
	DnsKeepaliveSec     int      `json:"dns_keepalive_sec"`
	DnsUdpTimeoutMs     int      `json:"dns_udp_timeout_ms"`
	DnsPayloadSize      int      `json:"dns_payload_size"`
	DnsDiscoveryList    string   `json:"dns_discovery_list"`
	DnsDiscoveryCustom  string   `json:"dns_discovery_custom"`
	DnsScanLimit        int      `json:"dns_scan_limit"`
	DnsScanWorkers      int      `json:"dns_scan_workers"`
	DnsScanSource       string   `json:"dns_scan_source"`
	DnsSshEnabled       bool     `json:"dns_ssh_enabled"`
	DnsSshHost          string   `json:"dns_ssh_host"`
	DnsSshPort          int      `json:"dns_ssh_port"`
	DnsSshUser          string   `json:"dns_ssh_user"`
	DnsSshPass          string   `json:"dns_ssh_pass"`
	DnsSshPrivKey       string   `json:"dns_ssh_priv_key"`
	DnsSshPassphrase    string   `json:"dns_ssh_passphrase"`
	DnsSocksUser        string   `json:"dns_socks_user"`
	DnsSocksPass        string   `json:"dns_socks_pass"`
	ConnectionMode      string   `json:"connection_mode"`
	LocalHttpAddr       string   `json:"local_http_addr"`
	ProxyAuthUser       string   `json:"proxy_auth_user"`
	ProxyAuthPass       string   `json:"proxy_auth_pass"`
	WgPrivateKey        string   `json:"wg_private_key"`
	WgPeerPublicKey     string   `json:"wg_peer_public_key"`
	WgPresharedKey      string   `json:"wg_preshared_key"`
	WgEndpoint          string   `json:"wg_endpoint"`
	WgLocalIP           string   `json:"wg_local_ip"`
	WgDNS               string   `json:"wg_dns"`
	WgMTU               int      `json:"wg_mtu"`
	WgReserved          []int    `json:"wg_reserved"`
	AwgJc               int      `json:"awg_jc"`
	AwgJmin             int      `json:"awg_jmin"`
	AwgJmax             int      `json:"awg_jmax"`
	AwgS1               int      `json:"awg_s1"`
	AwgS2               int      `json:"awg_s2"`
	AwgH1               string   `json:"awg_h1"`
	AwgH2               string   `json:"awg_h2"`
	AwgH3               string   `json:"awg_h3"`
	AwgH4               string   `json:"awg_h4"`
	AwgI1               string   `json:"awg_i1"`
	AwgI2               string   `json:"awg_i2"`
	AwgI3               string   `json:"awg_i3"`
	AwgI4               string   `json:"awg_i4"`
	AwgI5               string   `json:"awg_i5"`
}

func isAetherMode(mode string) bool {
	return mode == "aether" || mode == "warp"
}

func isIkev2Mode(mode string) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "ikev2" || m == "relay" || m == "ikev2-eap"
}

func (p ClientProfile) isPsiphonBeastMode() bool {
	if p.PsiphonBeastMode == nil {
		return true
	}
	return *p.PsiphonBeastMode
}

func (p ClientProfile) psiphonBeastWorkerCount() int {
	return clampPsiphonBeastWorkers(p.PsiphonBeastWorkers)
}

func (p ClientProfile) normalizedAetherScanMode() string {
	return normalizeAetherScanMode(p.AetherScanMode, p.WarpDeepScan)
}

func (p ClientProfile) isPsiphonViaAether() bool {
	if p.PsiphonViaAether == nil {
		return true
	}
	return *p.PsiphonViaAether
}

func (p ClientProfile) hasDomesticBypassEnabled() bool {
	if p.KillSwitch {
		return false
	}
	if p.BypassIran != nil {
		return *p.BypassIran
	}
	return len(p.DomesticSuffixes) > 0
}

func (e *Engine) hasDomesticBypassEnabled() bool {
	if e == nil {
		return false
	}
	return e.profile.hasDomesticBypassEnabled()
}

func (p ClientProfile) isIkev2ViaAether() bool {
	if p.Ikev2ViaAether == nil {
		return true
	}
	return *p.Ikev2ViaAether
}

func (p ClientProfile) isIkev2AutoCA() bool {
	if p.Ikev2AutoCA == nil {
		return true
	}
	return *p.Ikev2AutoCA
}

var defaultCdnFrontingIps = []string{
	"13.224.161.90:443",
	"18.64.174.12:443",
	"151.101.1.57:443",
	"104.16.123.96:443",
	"162.159.135.42:443",
	"188.114.97.3:443",
}

var psiphonCloudFrontIps = []string{
	"13.224.161.90:443",
	"13.32.208.110:443",
	"18.64.174.12:443",
	"18.160.10.22:443",
	"52.84.150.40:443",
	"54.192.18.21:443",
	"99.84.208.15:443",
	"108.156.22.14:443",
	"13.32.121.18:443",
	"13.33.187.45:443",
	"13.35.115.60:443",
	"13.224.29.10:443",
	"13.225.103.22:443",
	"13.226.40.14:443",
	"13.227.74.33:443",
	"18.65.25.14:443",
	"18.66.96.20:443",
	"18.67.110.18:443",
	"18.154.144.28:443",
	"18.160.140.42:443",
	"18.164.16.12:443",
	"52.85.151.40:443",
	"54.192.150.12:443",
	"54.230.80.18:443",
	"54.239.192.14:443",
	"64.252.64.12:443",
	"65.8.158.24:443",
	"65.9.80.16:443",
	"70.132.40.10:443",
	"99.84.120.22:443",
	"99.86.4.18:443",
	"108.157.4.22:443",
	"108.158.40.18:443",
	"108.159.16.20:443",
	"130.176.128.14:443",
	"143.204.22.18:443",
	"204.246.164.10:443",
	"205.251.200.12:443",
	"216.137.32.16:443",
}

// Live-verified Fastly anycast IPs serving Psiphon meek backend (.132 / .223 / .63 / .194 maps)
var psiphonFastlyIps = []string{
	"151.101.2.132:443",
	"151.101.66.132:443",
	"151.101.130.132:443",
	"151.101.194.132:443",
	"146.75.46.132:443",
	"151.101.1.223:443",
	"151.101.0.223:443",
	"151.101.1.63:443",
	"199.232.16.132:443",
	"151.101.1.132:443",
	"151.101.3.132:443",
	"151.101.65.132:443",
	"151.101.67.132:443",
	"151.101.129.132:443",
	"151.101.131.132:443",
	"151.101.193.132:443",
	"151.101.195.132:443",
	"151.101.64.223:443",
	"151.101.128.223:443",
	"151.101.192.223:443",
	"151.101.65.63:443",
	"151.101.129.63:443",
	"151.101.193.63:443",
	"146.75.34.132:443",
	"146.75.42.132:443",
	"146.75.50.132:443",
	"146.75.78.132:443",
	"146.75.110.132:443",
	"199.232.34.132:443",
	"199.232.42.132:443",
	"199.232.64.132:443",
	"199.232.98.132:443",
	"199.232.114.132:443",
	"199.232.194.132:443",
	"185.31.16.132:443",
	"185.31.18.132:443",
	"157.52.64.132:443",
	"172.111.64.132:443",
	"23.235.32.132:443",
	"104.156.80.132:443",
}

var psiphonFastlyHttpIps = []string{
	"199.232.16.132:80",
	"151.101.2.132:80",
	"151.101.66.132:80",
	"151.101.130.132:80",
	"151.101.194.132:80",
	"146.75.46.132:80",
	"151.101.1.132:80",
	"151.101.3.132:80",
	"151.101.65.132:80",
	"151.101.129.132:80",
	"151.101.193.132:80",
	"151.101.195.132:80",
	"146.75.34.132:80",
	"146.75.78.132:80",
	"146.75.110.132:80",
	"199.232.34.132:80",
	"199.232.64.132:80",
	"199.232.98.132:80",
	"199.232.114.132:80",
	"199.232.194.132:80",
}

// Live-verified Akamai clean edge IPs (Shir o Khorshid curated + meek-verified)
var psiphonAkamaiIps = []string{
	"23.215.0.206:443",
	"23.215.0.203:443",
	"92.123.102.43:443",
	"23.48.200.145:443",
	"23.215.0.200:443",
	"23.215.0.195:443",
	"23.215.0.198:443",
	"23.48.200.140:443",
	"92.123.102.40:443",
	"104.86.110.145:443",
	"23.203.160.45:443",
	"23.59.240.20:443",
	"23.32.24.18:443",
	"23.44.16.22:443",
	"23.52.80.14:443",
	"23.62.112.16:443",
	"23.72.140.20:443",
	"23.192.48.12:443",
	"23.195.24.18:443",
	"23.207.12.24:443",
	"23.212.104.14:443",
	"23.220.48.18:443",
	"92.122.144.22:443",
	"92.123.64.18:443",
	"104.64.18.14:443",
	"104.72.24.20:443",
	"104.80.48.16:443",
	"104.96.112.12:443",
	"184.24.18.16:443",
	"184.28.40.22:443",
	"184.84.64.14:443",
	"2.16.40.18:443",
	"2.20.80.22:443",
}

var psiphonCloudflareCdnIps = []string{
	"104.16.123.96:443",
	"104.17.148.22:443",
	"104.18.2.161:443",
	"172.64.155.1:443",
	"162.159.135.42:443",
	"188.114.97.3:443",
	"104.16.132.229:443",
	"104.16.0.6:443",
	"104.17.175.85:443",
	"104.17.24.12:443",
	"104.18.0.6:443",
	"104.18.25.120:443",
	"104.19.148.10:443",
	"104.20.45.22:443",
	"104.21.64.15:443",
	"104.22.18.90:443",
	"104.24.4.6:443",
	"104.25.12.34:443",
	"104.26.8.14:443",
	"104.27.160.20:443",
	"162.159.136.42:443",
	"162.159.137.42:443",
	"162.159.138.42:443",
	"162.159.198.2:443",
	"162.159.199.186:443",
	"172.64.32.10:443",
	"172.64.148.10:443",
	"172.65.16.24:443",
	"172.66.40.18:443",
	"172.67.128.42:443",
	"141.101.64.15:443",
	"141.101.112.40:443",
	"108.162.192.12:443",
	"108.162.208.34:443",
	"198.41.128.18:443",
	"198.41.200.42:443",
	"190.93.240.20:443",
	"197.234.240.12:443",
	"173.245.48.24:443",
	"131.0.72.16:443",
	"103.21.244.10:443",
	"103.22.200.12:443",
	"103.31.4.18:443",
}

var psiphonAzureCdnIps = []string{
	"13.107.246.40:443",
	"13.107.213.40:443",
	"204.79.197.200:443",
	"13.107.237.40:443",
	"13.107.246.45:443",
	"13.107.246.51:443",
	"13.107.246.60:443",
	"13.107.213.45:443",
	"13.107.213.51:443",
	"150.171.27.10:443",
	"150.171.28.10:443",
	"152.199.19.161:443",
	"117.18.237.29:443",
	"72.21.81.200:443",
}

var psiphonGoogleCdnIps = []string{
	"142.250.185.78:443",
	"172.217.16.78:443",
	"216.58.214.174:443",
	"142.251.36.46:443",
	"142.250.74.14:443",
	"142.250.180.14:443",
	"142.250.186.46:443",
	"142.251.20.46:443",
	"142.251.140.14:443",
	"172.217.22.14:443",
	"172.217.168.46:443",
	"216.58.208.14:443",
	"34.117.59.81:443",
	"35.190.247.1:443",
	"130.211.0.10:443",
}

var psiphonGcoreCdnIps = []string{
	"92.223.64.10:443",
	"92.223.80.12:443",
	"92.223.92.18:443",
	"5.101.216.12:443",
	"146.185.128.14:443",
	"199.232.18.10:443",
}

var psiphonBunnyCdnIps = []string{
	"89.187.160.12:443",
	"89.187.176.22:443",
	"185.93.1.12:443",
	"169.150.224.18:443",
	"193.29.104.14:443",
}

var psiphonCdn77Ips = []string{
	"185.172.148.10:443",
	"185.229.188.14:443",
	"138.199.16.18:443",
	"89.187.164.20:443",
}

var psiphonEdgioCdnIps = []string{
	"152.195.19.97:443",
	"152.199.19.161:443",
	"93.184.216.34:443",
	"72.21.81.200:443",
	"152.195.32.42:443",
}

var psiphonArvanCdnIps = []string{
	"185.143.232.253:443",
	"185.143.233.253:443",
	"185.143.234.253:443",
	"185.143.235.253:443",
	"92.114.16.12:443",
}

// Expanded Deep Scan clean CDN edge pools across multiple /16 & /24 CIDRs
var psiphonDeepFastlyIps = []string{
	"151.101.1.194:443",
	"151.101.65.194:443",
	"151.101.129.194:443",
	"151.101.193.194:443",
	"146.75.34.132:443",
	"146.75.78.132:443",
	"199.232.34.132:443",
	"199.232.64.132:443",
	"151.101.3.132:443",
	"151.101.195.132:443",
	"151.101.4.132:443",
	"151.101.68.132:443",
	"151.101.132.132:443",
	"151.101.196.132:443",
	"151.101.8.223:443",
	"151.101.72.223:443",
	"151.101.136.223:443",
	"151.101.200.223:443",
	"146.75.2.132:443",
	"146.75.18.132:443",
	"146.75.62.132:443",
	"146.75.94.132:443",
	"146.75.126.132:443",
	"199.232.2.132:443",
	"199.232.18.132:443",
	"199.232.48.132:443",
	"199.232.82.132:443",
	"199.232.130.132:443",
	"199.232.162.132:443",
	"199.232.210.132:443",
	"199.27.72.132:443",
	"199.27.76.132:443",
}

var psiphonDeepFastlyHttpIps = []string{
	"151.101.1.194:80",
	"151.101.65.194:80",
	"146.75.34.132:80",
	"199.232.34.132:80",
	"151.101.129.194:80",
	"151.101.193.194:80",
	"146.75.42.132:80",
	"146.75.50.132:80",
	"199.232.42.132:80",
	"199.232.82.132:80",
	"199.232.130.132:80",
	"185.31.16.132:80",
}

var psiphonDeepAkamaiIps = []string{
	"23.215.0.195:443",
	"23.215.0.198:443",
	"23.48.200.140:443",
	"92.123.102.40:443",
	"104.86.110.145:443",
	"23.203.160.45:443",
	"23.59.240.20:443",
	"23.1.48.22:443",
	"23.3.104.14:443",
	"23.36.24.16:443",
	"23.54.112.18:443",
	"23.74.16.20:443",
	"23.201.32.22:443",
	"23.214.12.18:443",
	"23.218.80.14:443",
	"23.222.40.16:443",
	"92.122.96.18:443",
	"92.123.16.22:443",
	"104.68.40.16:443",
	"104.76.80.14:443",
	"104.84.16.20:443",
	"104.92.48.18:443",
	"104.100.24.22:443",
	"184.26.12.18:443",
	"184.50.32.16:443",
	"184.86.24.20:443",
	"2.18.24.16:443",
	"2.22.16.18:443",
}

var psiphonDeepCloudFrontIps = []string{
	"13.224.29.10:443",
	"13.35.16.12:443",
	"18.65.25.14:443",
	"52.85.151.40:443",
	"99.86.4.18:443",
	"108.157.4.22:443",
	"13.224.96.18:443",
	"13.225.48.20:443",
	"13.226.128.14:443",
	"13.227.16.22:443",
	"13.32.40.16:443",
	"13.33.80.18:443",
	"18.64.48.20:443",
	"18.66.16.22:443",
	"18.67.64.14:443",
	"18.154.16.18:443",
	"18.160.64.20:443",
	"18.164.128.16:443",
	"52.84.24.18:443",
	"54.192.80.22:443",
	"54.230.16.14:443",
	"54.239.128.20:443",
	"65.8.40.16:443",
	"65.9.160.18:443",
	"99.84.48.22:443",
	"99.86.112.14:443",
	"108.156.96.18:443",
	"108.158.128.20:443",
	"108.159.80.16:443",
	"130.176.40.18:443",
	"143.204.96.22:443",
}

var psiphonDeepCloudflareIps = []string{
	"104.16.132.229:443",
	"104.17.175.85:443",
	"104.18.25.120:443",
	"162.159.136.42:443",
	"162.159.138.42:443",
	"172.64.148.10:443",
	"104.16.40.18:443",
	"104.16.88.24:443",
	"104.17.64.18:443",
	"104.17.200.42:443",
	"104.18.12.16:443",
	"104.18.36.22:443",
	"104.19.40.14:443",
	"104.20.16.20:443",
	"104.21.12.18:443",
	"104.22.48.22:443",
	"104.24.24.16:443",
	"104.25.64.18:443",
	"104.26.12.20:443",
	"104.27.32.14:443",
	"172.64.80.18:443",
	"172.65.48.22:443",
	"172.66.16.14:443",
	"172.67.40.20:443",
	"172.67.192.18:443",
	"141.101.72.16:443",
	"141.101.120.22:443",
	"108.162.200.14:443",
	"108.162.216.18:443",
	"198.41.144.20:443",
	"198.41.224.16:443",
	"162.158.10.22:443",
	"162.158.104.18:443",
}

// Official public CDN Fronting IPv4 CIDR pools for massive high-diversity edge sampling.
var (
	psiphonFastlyCidrs = []string{
		"151.101.0.0/16",
		"146.75.0.0/17",
		"199.232.0.0/16",
		"185.31.16.0/22",
		"157.52.64.0/18",
		"172.111.64.0/18",
		"199.27.72.0/21",
		"23.235.32.0/20",
		"104.156.80.0/20",
	}
	psiphonAkamaiCidrs = []string{
		"23.215.0.0/18",
		"23.48.192.0/18",
		"23.59.240.0/20",
		"23.203.160.0/19",
		"92.123.96.0/19",
		"104.86.96.0/19",
		"104.64.0.0/14",
		"184.24.0.0/13",
		"2.16.0.0/13",
	}
	psiphonCloudFrontCidrs = []string{
		"13.224.0.0/14",
		"13.32.0.0/15",
		"13.35.0.0/16",
		"18.64.0.0/14",
		"52.84.0.0/15",
		"54.192.0.0/16",
		"99.84.0.0/16",
		"99.86.0.0/16",
		"108.156.0.0/14",
		"130.176.0.0/16",
		"143.204.0.0/16",
		"65.8.0.0/16",
		"64.252.64.0/18",
		"204.246.164.0/22",
	}
	psiphonCloudflareCidrs = []string{
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"198.41.128.0/17",
		"190.93.240.0/20",
		"197.234.240.0/22",
		"131.0.72.0/22",
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"162.158.0.0/15",
	}
	psiphonAzureCidrs = []string{
		"13.107.246.0/24",
		"13.107.213.0/24",
		"13.107.237.0/24",
		"204.79.197.0/24",
		"150.171.27.0/24",
		"150.171.28.0/24",
		"152.199.19.0/24",
		"117.18.237.0/24",
	}
	psiphonGoogleCidrs = []string{
		"142.250.0.0/15",
		"172.217.0.0/16",
		"216.58.192.0/19",
		"34.117.0.0/16",
		"35.190.0.0/16",
		"130.211.0.0/22",
	}
	psiphonGcoreCidrs = []string{
		"92.223.64.0/19",
		"199.232.16.0/20",
		"5.101.216.0/22",
		"146.185.128.0/20",
	}
	psiphonBunnyCidrs = []string{
		"89.187.160.0/19",
		"185.93.1.0/24",
		"169.150.224.0/19",
		"193.29.104.0/22",
	}
	psiphonCdn77Cidrs = []string{
		"185.172.148.0/22",
		"185.229.188.0/22",
		"138.199.0.0/18",
		"89.187.164.0/22",
	}
	psiphonEdgioCidrs = []string{
		"152.195.0.0/16",
		"152.199.0.0/16",
		"93.184.216.0/24",
		"72.21.81.0/24",
	}
	psiphonArvanCidrs = []string{
		"185.143.232.0/22",
		"185.143.233.0/24",
		"92.114.16.0/20",
	}
)

var (
	lifecycleMu       sync.Mutex
	activeMu          sync.Mutex
	activeEngine      *Engine
	tunMu             sync.Mutex
	tunStatsMu        sync.RWMutex
	tunEngineOn       bool
	tunInitOnce       sync.Once
	tunInitErr        error
	tunRouterLn       net.Listener
	tunRouterAddr     string
	tunBridgeClient   *os.File
	activeTunFile     atomic.Pointer[os.File]
	activeSocksTarget atomic.Value // stores current session SOCKS5 addr or ""
	tunRouterConnsMu  sync.Mutex
	tunRouterConns    = make(map[net.Conn]struct{})
	activePsiphonMu      sync.Mutex
	activePsiphonDone    chan struct{}
	activePsiphonCancel  context.CancelFunc
	activePsiphonCloseUp func()
)

func trackTunRouterConn(c net.Conn) {
	if c == nil {
		return
	}
	tunRouterConnsMu.Lock()
	tunRouterConns[c] = struct{}{}
	tunRouterConnsMu.Unlock()
}

func untrackTunRouterConn(c net.Conn) {
	if c == nil {
		return
	}
	tunRouterConnsMu.Lock()
	delete(tunRouterConns, c)
	tunRouterConnsMu.Unlock()
}

func closeAllTunRouterConns() {
	tunRouterConnsMu.Lock()
	conns := make([]net.Conn, 0, len(tunRouterConns))
	for c := range tunRouterConns {
		conns = append(conns, c)
	}
	tunRouterConns = make(map[net.Conn]struct{})
	tunRouterConnsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

var tunCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func tuneTcpConnForSpeed(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(4 * 1024 * 1024)
		_ = tc.SetWriteBuffer(4 * 1024 * 1024)
	}
}

func pipeTunRouterPair(a, b net.Conn) {
	defer func() { _ = recover() }()
	tuneTcpConnForSpeed(a)
	tuneTcpConnForSpeed(b)
	trackTunRouterConn(a)
	trackTunRouterConn(b)
	defer func() {
		untrackTunRouterConn(a)
		untrackTunRouterConn(b)
		_ = a.Close()
		_ = b.Close()
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := tunCopyBufPool.Get().(*[]byte)
		defer tunCopyBufPool.Put(bp)
		_, _ = io.CopyBuffer(b, a, *bp)
		if wc, ok := b.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = b.Close()
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := tunCopyBufPool.Get().(*[]byte)
		defer tunCopyBufPool.Put(bp)
		_, _ = io.CopyBuffer(a, b, *bp)
		if wc, ok := a.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = a.Close()
		}
	}()
	wg.Wait()
}

func writeNonBlockWithRetry(f *os.File, data []byte) {
	if f == nil || len(data) == 0 {
		return
	}
	for retry := 0; retry < 160; retry++ {
		_, err := f.Write(data)
		if err == nil {
			return
		}
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, os.ErrDeadlineExceeded) {
			if retry < 20 {
				runtime.Gosched()
			} else {
				time.Sleep(150 * time.Microsecond)
			}
			continue
		}
		return
	}
}

func tunPumpIdleSleep(idleSpins int) time.Duration {
	switch {
	case idleSpins < 8:
		return 150 * time.Microsecond
	case idleSpins < 24:
		return 600 * time.Microsecond
	case idleSpins < 64:
		return 2 * time.Millisecond
	default:
		return 6 * time.Millisecond
	}
}

// ensurePersistentTunRouter starts tun2socks AT MOST ONCE per process over an AF_UNIX SOCK_DGRAM
// socketpair and routes all TCP/UDP SOCKS5 streams dynamically via activeSocksTarget.
// Never calling engine.Stop()/Start() a second time prevents gVisor/tun2socks v2.6.0 teardown
// double-close crashes (fdsan SIGABRT in libramercore.so) on 2nd+ VPN disconnects.
func ensurePersistentTunRouter() error {
	tunInitOnce.Do(func() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			tunInitErr = fmt.Errorf("tun router listen failed: %w", err)
			return
		}
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		if err != nil {
			_ = ln.Close()
			tunInitErr = fmt.Errorf("tun socketpair failed: %w", err)
			return
		}
		for _, fd := range fds {
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4*1024*1024)
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4*1024*1024)
		}
		_ = syscall.SetNonblock(fds[0], true)
		clientFile := os.NewFile(uintptr(fds[0]), "ramer-tun-bridge")
		if clientFile == nil {
			_ = syscall.Close(fds[0])
			_ = syscall.Close(fds[1])
			_ = ln.Close()
			tunInitErr = errors.New("tun bridge file init failed")
			return
		}

		tunRouterLn = ln
		tunRouterAddr = ln.Addr().String()
		tunBridgeClient = clientFile

		// Permanent SOCKS5 TCP/UDP forwarder to whichever session activeSocksTarget points to
		go func() {
			defer func() { _ = recover() }()
			for {
				c, accErr := ln.Accept()
				if accErr != nil {
					time.Sleep(25 * time.Millisecond)
					continue
				}
				target, _ := activeSocksTarget.Load().(string)
				if target == "" {
					_ = c.Close()
					continue
				}
				go func(cli net.Conn, dst string) {
					defer func() { _ = recover() }()
					up, dErr := net.DialTimeout("tcp", dst, 6*time.Second)
					if dErr != nil {
						_ = cli.Close()
						return
					}
					pipeTunRouterPair(cli, up)
				}(c, target)
			}
		}()

		// Permanent single-instance downlink reader: tun2socks -> activeTunFile
		go func() {
			defer func() { _ = recover() }()
			buf := make([]byte, 65536)
			idleSpins := 0
			for {
				n, rErr := clientFile.Read(buf)
				if n > 0 {
					idleSpins = 0
					if tf := activeTunFile.Load(); tf != nil {
						writeNonBlockWithRetry(tf, buf[:n])
					}
				}
				if rErr != nil {
					if errors.Is(rErr, os.ErrDeadlineExceeded) || errors.Is(rErr, syscall.EAGAIN) || errors.Is(rErr, syscall.EWOULDBLOCK) {
						idleSpins++
						time.Sleep(tunPumpIdleSleep(idleSpins))
						continue
					}
					idleSpins = 0
					time.Sleep(5 * time.Millisecond)
				}
			}
		}()

		key := &engine.Key{
			Device:   fmt.Sprintf("fd://%d", fds[1]),
			Proxy:    "socks5://" + tunRouterAddr,
			MTU:      1400,
			LogLevel: "error",
		}
		tunMu.Lock()
		engine.Insert(key)
		engine.Start()
		tunStatsMu.Lock()
		tunEngineOn = true
		tunStatsMu.Unlock()
		tunMu.Unlock()
	})
	return tunInitErr
}

// Engine orchestrates strict protocol-isolated tunneling:
// Xray-core (V2Ray/REALITY/WG), Aether (MASQUE + WireGuard netstack), standalone Psiphon Core, or Telegram-only DNS.
type Engine struct {
	running            atomic.Bool
	tunFd              atomic.Int64
	tunFile            *os.File
	tunFileCloseOnce   sync.Once
	tunPumpDone        chan struct{}
	profile            ClientProfile
	timeoutSec         int
	aead               cipher.AEAD
	mu                 sync.Mutex
	listener           net.Listener
	httpListener       net.Listener
	internalListener    net.Listener
	internalSocksAddr   string
	freeBridgeSocksAddr string
	xrayServer          *xraycore.Instance
	httpClient         *http.Client
	warpMu             sync.Mutex
	wgDevice           *device.Device
	wgNet              *netstack.Net
	mciMasqueMu        sync.Mutex
	mciMasqueID        *mciMasqueIdentity
	mciSwarmMu         sync.Mutex
	mciLegs            []*mciSwarmLeg
	mciRR              atomic.Uint64
	masqueSniRR        atomic.Uint64
	masqueSniRankMu    sync.Mutex
	masqueSniRankCache map[string]masqueSniRankEntry
	mciDialTracker     *mciDialGuard
	mciStallSig        chan struct{}
	sshClient          *ssh.Client
	psiphonCancel      context.CancelFunc
	psiphonBridgeLn    net.Listener
	psiphonBridgeSrv   *psiphonSocksBridge
	psiphonSocksAddr   string
	psiphonDialTracker *mciDialGuard
	psiphonDone        chan struct{}
	psiphonTempDir     string
	isChildUpstream     bool
	aetherUpstream      *Engine
	ikev2Sess           *ikev2Session
	dnsSession          *dnsTunnelSession
	awgSess             *amneziaWireguardSession
	firefoxSess         *firefoxSession
	clientConnsMu      sync.Mutex
	clientConns        map[net.Conn]struct{}
	warpReady          atomic.Bool
	psiphonReady       atomic.Bool
	torReady           atomic.Bool
	torSocksAddr       atomic.Value
	torUpstreamSocks   atomic.Value
	dnsReady           atomic.Bool
	proxyReady         atomic.Bool
	connectState       atomic.Value // "connecting" | "connected" | "failed"
	activeWarpEP       atomic.Value
	activeTransport    atomic.Value
	activeCountry      atomic.Value
	countryProbeOnce   sync.Once
	lastError          atomic.Value
	stopCh             chan struct{}
	stopOnce           sync.Once
	stopping           atomic.Bool
	baseUp             int64
	baseDown           int64
	bytesUp            atomic.Int64
	bytesDown          atomic.Int64
	lastFlowNano       atomic.Int64
	tunActive          atomic.Bool
}

func (e *Engine) closeSessionTunFile() {
	if e == nil {
		return
	}
	e.tunFileCloseOnce.Do(func() {
		if e.tunFile != nil {
			activeTunFile.CompareAndSwap(e.tunFile, nil)
			_ = e.tunFile.Close()
			e.tunFile = nil
		}
		if fd := e.tunFd.Swap(-1); fd > 0 {
			_ = syscall.Close(int(fd))
		}
	})
}

func (e *Engine) closeTunAndInterruptFast() {
	if e == nil {
		return
	}
	e.stopping.Store(true)
	e.running.Store(false)
	if !e.isChildUpstream {
		activeSocksTarget.Store("")
		closeAllTunRouterConns()
		e.closeSessionTunFile()
		e.tunActive.Store(false)
	}
	e.closeAllClientConns()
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
			for off := 0; off < len(p); off += c.fragSize {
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
				if end < len(p) {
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
			MinVersion: tls.VersionTLS12,
			ServerName: "cloudflare-dns.com",
		},
		IdleConnTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func StartTunnel(tunFd int64, profileJSON string) error {
	// Fast-interrupt any previous active engine before waiting on lifecycleMu so
	// stalled upstream dials cannot wedge subsequent connects on "Connecting...".
	activeMu.Lock()
	peekPrev := activeEngine
	activeMu.Unlock()
	if peekPrev != nil {
		peekPrev.closeTunAndInterruptFast()
	}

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
	if prof.MaxQPS <= 0 {
		prof.MaxQPS = 4
	} else if prof.MaxQPS > 10 {
		prof.MaxQPS = 10
	}
	if prof.LocalSocksAddr == "" {
		prof.LocalSocksAddr = "127.0.0.1:10808"
	}
	if strings.EqualFold(strings.TrimSpace(prof.ConnectionMode), "proxy") && strings.TrimSpace(prof.LocalHttpAddr) == "" {
		sockHost, _, spErr := net.SplitHostPort(prof.LocalSocksAddr)
		if spErr != nil || strings.TrimSpace(sockHost) == "" {
			sockHost = "127.0.0.1"
		}
		prof.LocalHttpAddr = net.JoinHostPort(sockHost, "10809")
	}
	if prof.SharedSecret == "" {
		prof.SharedSecret = "ramer-default-session-key"
	}
	if prof.Regime == "" {
		prof.Regime = "normal"
	}
	if prof.ConnectTimeoutSec < 15 || prof.ConnectTimeoutSec > 360 {
		prof.ConnectTimeoutSec = 300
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
		case "extreme", "mci":
			prof.WarpJunkCount = 6
		default:
			prof.WarpJunkCount = 4
		}
	}
	if prof.Mode == "" {
		prof.Mode = "aether"
	}

	aead, err := DeriveAEAD(prof.SharedSecret)
	if err != nil {
		return err
	}

	var baseUp, baseDown int64
	tunStatsMu.RLock()
	if tunEngineOn {
		snap := statistic.DefaultManager.Snapshot()
		baseUp = int64(snap.UploadTotal)
		baseDown = int64(snap.DownloadTotal)
	}
	tunStatsMu.RUnlock()
	eng := &Engine{
		profile:            prof,
		timeoutSec:         prof.ConnectTimeoutSec,
		aead:               aead,
		httpClient:         newFragmentedHTTPClient(prof.FragmentSize),
		stopCh:             make(chan struct{}),
		mciDialTracker:     newMciDialGuard(),
		psiphonDialTracker: newMciDialGuard(),
		mciStallSig:        make(chan struct{}, 8),
		baseUp:             baseUp,
		baseDown:           baseDown,
	}
	eng.tunFd.Store(tunFd)
	eng.activeWarpEP.Store("")
	eng.activeCountry.Store("")
	eng.lastError.Store("")
	eng.connectState.Store("connecting")
	eng.activeTransport.Store("در حال آماده‌سازی هسته اتصال...")
	eng.running.Store(true)

	activeMu.Lock()
	activeEngine = eng
	activeMu.Unlock()

	clearActiveOnErr := func() {
		activeMu.Lock()
		if activeEngine == eng {
			activeEngine = nil
		}
		activeMu.Unlock()
	}

	// Route WireGuard and AmneziaWG (including wireguard JSON profiles) to native netstack/AWG engine.
	isWireguardMode := isWireguardEngineMode(prof.Mode)
	isAnyTlsOrSnell := isAnyTlsEngineMode(prof.Mode) || isSnellEngineMode(prof.Mode)
	isXrayMode := !isWireguardMode && !isAnyTlsOrSnell && (prof.Mode == "xray" || prof.Mode == "vless" || prof.Mode == "vmess" || prof.Mode == "trojan" || prof.Mode == "ss" || prof.Mode == "shadowsocks" || prof.Mode == "socks" || prof.Mode == "http" || prof.Mode == "custom" || prof.Mode == "json" || (strings.TrimSpace(prof.XrayConfigJSON) != "" && !isAetherMode(prof.Mode) && prof.Mode != "psiphon" && !isTorMode(prof.Mode) && !isIkev2Mode(prof.Mode) && !isDnsTunnelMode(prof.Mode) && !isFirefoxMode(prof.Mode)))
	bindPublicListeners := func() error {
		ln, lErr := net.Listen("tcp", prof.LocalSocksAddr)
		if lErr != nil {
			ln, lErr = net.Listen("tcp", "127.0.0.1:0")
			if lErr != nil {
				return lErr
			}
			prof.LocalSocksAddr = ln.Addr().String()
			eng.profile.LocalSocksAddr = prof.LocalSocksAddr
		}
		eng.listener = ln
		requireSocksAuth := strings.TrimSpace(prof.ProxyAuthUser) != ""
		go eng.serveSocksLoopOn(ln, requireSocksAuth)

		if requireSocksAuth {
			if intLn, intErr := net.Listen("tcp", "127.0.0.1:0"); intErr == nil {
				eng.internalListener = intLn
				eng.internalSocksAddr = intLn.Addr().String()
				go eng.serveSocksLoopOn(intLn, false)
			}
		}

		if httpAddr := strings.TrimSpace(prof.LocalHttpAddr); httpAddr != "" {
			if hLn, hErr := net.Listen("tcp", httpAddr); hErr == nil {
				eng.httpListener = hLn
				go eng.serveHttpProxyLoop(hLn)
			}
		}
		return nil
	}

	if isXrayMode && prof.ProxyViaWarpInWarp {
		if strings.TrimSpace(prof.XrayConfigJSON) == "" {
			clearActiveOnErr()
			eng.markFailed("پیکربندی Xray خالی است؛ لطفاً لینک V2Ray معتبر وارد کنید.", "خطای پیکربندی V2Ray")
			eng.closeSessionTunFile()
			return errors.New("empty xray config json")
		}
		if lErr := bindPublicListeners(); lErr != nil {
			clearActiveOnErr()
			eng.running.Store(false)
			eng.closeSessionTunFile()
			return fmt.Errorf("socks listener failed: %w", lErr)
		}
		bridgeAp, brErr := allocateFreeLoopbackAddrPort()
		if brErr != nil {
			clearActiveOnErr()
			eng.Stop()
			return fmt.Errorf("free bridge port alloc failed: %w", brErr)
		}
		eng.freeBridgeSocksAddr = bridgeAp.String()
		preparedJSON := prepareXrayConfigForEngineWithDnsOptions(
			prof.XrayConfigJSON,
			"127.0.0.1",
			int(bridgeAp.Port()),
			"",
			"",
			"",
			0,
			prof.AdBlocker,
			prof.hasDomesticBypassEnabled(),
			prof.xrayDnsPolicy(),
		)
		xcfg, loadErr := xraycore.LoadConfig("json", strings.NewReader(preparedJSON))
		if loadErr != nil {
			clearActiveOnErr()
			eng.markFailed("خطای پیکربندی Xray: "+loadErr.Error(), "خطای پیکربندی V2Ray")
			eng.Stop()
			return fmt.Errorf("xray config error: %w", loadErr)
		}
		xsrv, newErr := xraycore.New(xcfg)
		if newErr != nil {
			clearActiveOnErr()
			eng.markFailed("خطای ساخت هسته Xray: "+newErr.Error(), "خطای ساخت هسته Xray")
			eng.Stop()
			return fmt.Errorf("xray init error: %w", newErr)
		}
		if startErr := xsrv.Start(); startErr != nil {
			_ = xsrv.Close()
			clearActiveOnErr()
			eng.markFailed("خطای اجرای Xray: "+startErr.Error(), "خطای اجرای Xray")
			eng.Stop()
			return fmt.Errorf("xray start error: %w", startErr)
		}
		eng.xrayServer = xsrv
		eng.activeTransport.Store("امنیت بالا (۱/۲): در حال اتصال به سرور رایگان V2Ray...")
		go eng.startXrayWithWarpInWarpSession()
	} else if isXrayMode {
		if strings.TrimSpace(prof.XrayConfigJSON) == "" {
			clearActiveOnErr()
			eng.markFailed("پیکربندی Xray خالی است؛ لطفاً لینک V2Ray معتبر وارد کنید.", "خطای پیکربندی V2Ray")
			eng.closeSessionTunFile()
			return errors.New("empty xray config json")
		}
		socksListenHost, socksPort := splitHostPortWithDefault(prof.LocalSocksAddr, "127.0.0.1", 10808)
		if testLn, testErr := net.Listen("tcp", net.JoinHostPort(socksListenHost, strconv.Itoa(socksPort))); testErr == nil {
			_ = testLn.Close()
		} else if ap, apErr := allocateFreeLoopbackAddrPort(); apErr == nil {
			socksPort = int(ap.Port())
			prof.LocalSocksAddr = net.JoinHostPort(socksListenHost, strconv.Itoa(socksPort))
			eng.profile.LocalSocksAddr = prof.LocalSocksAddr
		}
		internalTunPort := 0
		if tunFd > 0 && strings.TrimSpace(prof.ProxyAuthUser) != "" {
			if ap, apErr := allocateFreeLoopbackAddrPort(); apErr == nil {
				internalTunPort = int(ap.Port())
				eng.internalSocksAddr = ap.String()
			}
		}
		preparedJSON := prepareXrayConfigForEngineWithDnsOptions(
			prof.XrayConfigJSON,
			socksListenHost,
			socksPort,
			prof.LocalHttpAddr,
			prof.ProxyAuthUser,
			prof.ProxyAuthPass,
			internalTunPort,
			prof.AdBlocker,
			prof.hasDomesticBypassEnabled(),
			prof.xrayDnsPolicy(),
		)
		xcfg, loadErr := xraycore.LoadConfig("json", strings.NewReader(preparedJSON))
		if loadErr != nil {
			clearActiveOnErr()
			eng.markFailed("خطای پیکربندی Xray: "+loadErr.Error(), "خطای پیکربندی V2Ray")
			eng.closeSessionTunFile()
			return fmt.Errorf("xray config error: %w", loadErr)
		}
		xsrv, newErr := xraycore.New(xcfg)
		if newErr != nil {
			clearActiveOnErr()
			eng.markFailed("خطای ساخت هسته Xray: "+newErr.Error(), "خطای ساخت هسته Xray")
			eng.closeSessionTunFile()
			return fmt.Errorf("xray init error: %w", newErr)
		}
		if startErr := xsrv.Start(); startErr != nil {
			_ = xsrv.Close()
			clearActiveOnErr()
			eng.markFailed("خطای اجرای Xray: "+startErr.Error(), "خطای اجرای Xray")
			eng.closeSessionTunFile()
			return fmt.Errorf("xray start error: %w", startErr)
		}
		eng.xrayServer = xsrv
		eng.activeTransport.Store("در حال برقراری ارتباط واقعی با سرور V2Ray...")
		go eng.verifyXrayConnectivity()
	} else {
		if lErr := bindPublicListeners(); lErr != nil {
			clearActiveOnErr()
			eng.running.Store(false)
			eng.closeSessionTunFile()
			return fmt.Errorf("socks listener failed: %w", lErr)
		}

		switch {
		case isAetherMode(prof.Mode):
			go eng.startWarpSession()
		case prof.Mode == "psiphon":
			go eng.startPsiphonSession()
		case isTorMode(prof.Mode):
			go eng.startTorSession()
		case isIkev2Mode(prof.Mode):
			go eng.startIkev2Session()
		case isDnsTunnelMode(prof.Mode):
			go eng.startDnsTunnelSession()
		case isWireguardEngineMode(prof.Mode) && prof.ProxyViaWarpInWarp:
			go eng.startWireguardWithWarpInWarpSession()
		case isWireguardEngineMode(prof.Mode):
			go eng.startAmneziaWireguardSession()
		case isAnyTlsEngineMode(prof.Mode):
			go eng.startAnyTlsSession()
		case isSnellEngineMode(prof.Mode):
			go eng.startSnellSession()
		case isFirefoxMode(prof.Mode):
			go eng.startFirefoxSession()
		default:
			eng.markFailed("پروتکل انتخابی ناشناخته است: "+prof.Mode, "پروتکل نامعتبر")
		}
	}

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
		if err := ensurePersistentTunRouter(); err != nil {
			activeMu.Lock()
			if activeEngine == eng {
				activeEngine = nil
			}
			activeMu.Unlock()
			eng.Stop()
			return err
		}
		_ = syscall.SetNonblock(int(tunFd), true)
		tunFile := os.NewFile(uintptr(tunFd), "ramer-tun")
		if tunFile == nil {
			activeMu.Lock()
			if activeEngine == eng {
				activeEngine = nil
			}
			activeMu.Unlock()
			eng.Stop()
			return errors.New("tun file wrap failed")
		}
		eng.tunFd.Store(-1)
		eng.tunFile = tunFile
		eng.tunPumpDone = make(chan struct{})
		tunTarget := strings.TrimSpace(eng.internalSocksAddr)
		if tunTarget == "" {
			tunTarget = loopbackDialAddr(prof.LocalSocksAddr)
		}
		activeSocksTarget.Store(tunTarget)
		activeTunFile.Store(tunFile)
		eng.tunActive.Store(true)

		go func(tf *os.File, done chan struct{}) {
			defer func() { _ = recover() }()
			defer close(done)
			buf := make([]byte, 65536)
			idleSpins := 0
			for {
				n, rErr := tf.Read(buf)
				if n > 0 && tunBridgeClient != nil {
					idleSpins = 0
					writeNonBlockWithRetry(tunBridgeClient, buf[:n])
				}
				if rErr != nil {
					if errors.Is(rErr, syscall.EAGAIN) || errors.Is(rErr, syscall.EWOULDBLOCK) {
						if !eng.running.Load() || eng.stopping.Load() {
							return
						}
						idleSpins++
						time.Sleep(tunPumpIdleSleep(idleSpins))
						continue
					}
					return
				}
			}
		}(tunFile, eng.tunPumpDone)
	}

	return nil
}

func (e *Engine) markFailed(errMsg, transportMsg string) {
	if e.stopping.Load() || !e.running.Load() {
		return
	}
	e.warpReady.Store(false)
	e.psiphonReady.Store(false)
	e.torReady.Store(false)
	e.dnsReady.Store(false)
	e.proxyReady.Store(false)
	e.lastError.Store(errMsg)
	e.activeTransport.Store(transportMsg)
	e.connectState.Store("failed")
}

func parseCloudflareTraceCountry(body string) string {
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "loc=") {
			code := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "loc=")))
			if len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' && code != "XX" && code != "T1" {
				return code
			}
		}
	}
	return ""
}

func parseCountryIsJson(body string) string {
	idx := strings.Index(body, "{")
	if idx < 0 {
		return ""
	}
	var payload struct {
		Country string `json:"country"`
	}
	if err := json.Unmarshal([]byte(body[idx:]), &payload); err != nil {
		return ""
	}
	code := strings.ToUpper(strings.TrimSpace(payload.Country))
	if len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' && code != "XX" && code != "T1" {
		return code
	}
	return ""
}

func fetchCountryIsOverConn(rawConn net.Conn) string {
	if rawConn == nil {
		return ""
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(4 * time.Second))
	tConn := tls.Client(rawConn, &tls.Config{
		ServerName: "api.country.is",
		MinVersion: tls.VersionTLS12,
	})
	if err := tConn.Handshake(); err != nil {
		_ = tConn.Close()
		return ""
	}
	defer tConn.Close()
	if _, wErr := io.WriteString(tConn, "GET / HTTP/1.1\r\nHost: api.country.is\r\nUser-Agent: RAMVPN\r\nAccept: application/json\r\nConnection: close\r\n\r\n"); wErr != nil {
		return ""
	}
	buf := make([]byte, 2048)
	n, _ := io.ReadFull(tConn, buf)
	if n <= 0 {
		return ""
	}
	return parseCountryIsJson(string(buf[:n]))
}

func fetchCloudflareTraceCountry(rawConn net.Conn) string {
	if rawConn == nil {
		return ""
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(4 * time.Second))
	tConn := tls.Client(rawConn, &tls.Config{
		ServerName: "1.1.1.1",
		MinVersion: tls.VersionTLS12,
		RootCAs:    getRamerVerifiedRootCAs(),
	})
	if err := tConn.Handshake(); err != nil {
		_ = tConn.Close()
		return ""
	}
	defer tConn.Close()
	if _, wErr := io.WriteString(tConn, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: RAMVPN\r\nConnection: close\r\n\r\n"); wErr != nil {
		return ""
	}
	buf := make([]byte, 2048)
	n, _ := io.ReadFull(tConn, buf)
	if n <= 0 {
		// Short responses return io.ErrUnexpectedEOF with n > 0; check raw Read fallback
		if n == 0 {
			return ""
		}
	}
	return parseCloudflareTraceCountry(string(buf[:n]))
}

func fetchPlainCountryOverConn(rawConn net.Conn, host, path string) string {
	if rawConn == nil {
		return ""
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	tConn := tls.Client(rawConn, &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		RootCAs:    getRamerVerifiedRootCAs(),
	})
	if err := tConn.Handshake(); err != nil {
		_ = tConn.Close()
		return ""
	}
	defer tConn.Close()
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: curl/8.5.0\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
	if _, wErr := io.WriteString(tConn, req); wErr != nil {
		return ""
	}
	buf := make([]byte, 2048)
	n, _ := io.ReadFull(tConn, buf)
	if n <= 0 {
		return ""
	}
	raw := string(buf[:n])
	body := raw
	if sep := strings.Index(raw, "\r\n\r\n"); sep >= 0 {
		body = raw[sep+4:]
	}
	for _, line := range strings.Split(body, "\n") {
		cand := strings.ToUpper(strings.TrimSpace(line))
		if isValidIsoCountry(cand) {
			return cand
		}
	}
	return ""
}

func probeTunnelExitCountry(dialTarget func(addr string) (net.Conn, error)) string {
	// Always prefer true GeoIP endpoints before Cloudflare anycast trace (1.1.1.1/cdn-cgi/trace),
	// which can report a neighboring PoP (e.g., SG for an Indian exit IP).
	if c, err := dialTarget("api.country.is:443"); err == nil {
		if cc := fetchCountryIsOverConn(c); cc != "" {
			return cc
		}
	}
	if c, err := dialTarget("ipinfo.io:443"); err == nil {
		if cc := fetchPlainCountryOverConn(c, "ipinfo.io", "/country"); cc != "" {
			return cc
		}
	}
	if c, err := dialTarget("ifconfig.co:443"); err == nil {
		if cc := fetchPlainCountryOverConn(c, "ifconfig.co", "/country-iso"); cc != "" {
			return cc
		}
	}
	if c, err := dialTarget("1.1.1.1:443"); err == nil {
		if cc := fetchCloudflareTraceCountry(c); cc != "" {
			return cc
		}
	}
	return ""
}

func (e *Engine) triggerCountryProbeAsync() {
	if !e.running.Load() {
		return
	}
	e.countryProbeOnce.Do(func() {
		go func() {
			defer func() { _ = recover() }()
			if cur, _ := e.activeCountry.Load().(string); cur != "" {
				return
			}
			isTor := isTorMode(e.profile.Mode)
			maxAttempts := 2
			if isTor {
				maxAttempts = 6
			}
			for attempt := 0; attempt < maxAttempts && e.running.Load(); attempt++ {
				if cur, _ := e.activeCountry.Load().(string); cur != "" {
					return
				}
				var code string
				if e.profile.ProxyViaWarpInWarp {
					if wgN := e.getActiveMciWgNet(); wgN != nil {
						code = probeTunnelExitCountry(func(addr string) (net.Conn, error) {
							ctx, cancel := e.contextWithStopTimeout(4 * time.Second)
							defer cancel()
							return wgN.DialContext(ctx, "tcp", addr)
						})
					}
				} else {
					switch e.profile.Mode {
					case "psiphon":
						if sAddr := e.getPsiphonSocksAddr(); sAddr != "" {
							code = probeTunnelExitCountry(func(addr string) (net.Conn, error) {
								return dialViaSocks5(sAddr, addr, 4*time.Second)
							})
						}
					case "tor", "onion", "tor-aether":
						ctrlPort := e.profile.TorControlPort
						if ctrlPort <= 0 || ctrlPort > 65535 {
							ctrlPort = 19051
						}
						code = queryTorExitCountryFromControl(fmt.Sprintf("127.0.0.1:%d", ctrlPort), e.profile.TorCookiePath)
						if code == "" {
							if sAddr := e.getTorSocksAddr(); sAddr != "" {
								code = probeTunnelExitCountry(func(addr string) (net.Conn, error) {
									return dialViaSocks5(sAddr, addr, 12*time.Second)
								})
							}
						}
					case "xray", "vless", "vmess", "trojan", "ss", "shadowsocks", "socks", "http", "custom", "json":
						sAddr, sUser, sPass := e.activeInternalSocksAddr()
						if sAddr != "" {
							code = probeTunnelExitCountry(func(addr string) (net.Conn, error) {
								return dialViaSocks5WithAuth(sAddr, addr, sUser, sPass, 4*time.Second)
							})
						}
					case "wireguard", "wg", "amneziawg", "awg":
						if awgSess := e.getAmneziaSess(); awgSess != nil {
							code = probeTunnelExitCountry(func(addr string) (net.Conn, error) {
								ctx, cancel := e.contextWithStopTimeout(4 * time.Second)
								defer cancel()
								return awgSess.Dial(ctx, "tcp", addr)
							})
						}
					case "aether", "warp":
						if wgN := e.getActiveMciWgNet(); wgN != nil {
							code = probeTunnelExitCountry(func(addr string) (net.Conn, error) {
								ctx, cancel := e.contextWithStopTimeout(4 * time.Second)
								defer cancel()
								return wgN.DialContext(ctx, "tcp", addr)
							})
						}
				case "ikev2", "relay", "ikev2-eap":
						if ikSess := e.getIkev2Sess(); ikSess != nil && ikSess.tnet != nil {
							code = probeTunnelExitCountry(func(addr string) (net.Conn, error) {
								ctx, cancel := e.contextWithStopTimeout(4 * time.Second)
								defer cancel()
								return ikSess.tnet.DialContext(ctx, "tcp", addr)
							})
						}
				default:
						if isFirefoxMode(e.profile.Mode) {
							if ffSess := e.getFirefoxSess(); ffSess != nil {
								code = probeTunnelExitCountry(func(addr string) (net.Conn, error) {
									ctx, cancel := e.contextWithStopTimeout(5 * time.Second)
									defer cancel()
									rw, err := ffSess.dialConnectStream(ctx, addr)
									if err != nil {
										return nil, err
									}
									return &firefoxNetConnAdapter{rwc: rw}, nil
								})
							}
						} else if isDnsTunnelMode(e.profile.Mode) {
							code = probeTunnelExitCountry(func(addr string) (net.Conn, error) {
								ctx, cancel := e.contextWithStopTimeout(5 * time.Second)
								defer cancel()
								return e.dialDnsTunnelTarget(ctx, addr)
							})
						}
					}
				}
				if code != "" && e.running.Load() {
					e.activeCountry.Store(code)
					return
				}
				waitDur := 1200 * time.Millisecond
				if isTor {
					switch attempt {
					case 0:
						waitDur = 1000 * time.Millisecond
					case 1:
						waitDur = 1500 * time.Millisecond
					case 2:
						waitDur = 2200 * time.Millisecond
					default:
						waitDur = 3500 * time.Millisecond
					}
				}
				select {
				case <-e.stopCh:
					return
				case <-time.After(waitDur):
				}
			}
		}()
	})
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
	if !e.isChildUpstream {
		e.triggerCountryProbeAsync()
	}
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

	isAutoRegime := strings.EqualFold(strings.TrimSpace(e.profile.Regime), "auto")
	domesticSplit := e.hasDomesticBypassEnabled()
	primaryProbesLimit := 2
	var candidates []xrayCandidateSpec
	if isAutoRegime {
		candidates = buildXrayAdaptiveCandidateConfigsWithDnsOptions(e.profile.XrayConfigJSON, e.profile.Regime, 0, e.profile.AdBlocker, domesticSplit, e.profile.xrayDnsPolicy())
	}

	socksDialAddr, socksUser, socksPass := e.activeInternalSocksAddr()

	attempt := 0
	for e.running.Load() && time.Now().Before(deadline) {
		tgt := targets[attempt%len(targets)]
		attempt++
		stepTimeout := time.Until(deadline)
		maxStep := 6500 * time.Millisecond
		if isAutoRegime && len(candidates) > 1 && attempt <= primaryProbesLimit {
			maxStep = 3500 * time.Millisecond
		}
		if stepTimeout > maxStep {
			stepTimeout = maxStep
		}
		if dialErr := probeSocks5TargetWithAuth(socksDialAddr, tgt.host, tgt.port, tgt.sni, socksUser, socksPass, stepTimeout); dialErr == nil {
			label := "V2Ray متصل"
			if isAutoRegime {
				label = "V2Ray خودکار/مستقیم متصل"
			}
			e.markConnected(label, false)
			return
		}

		// When regime is auto and primary direct probes failed, probe adaptive anti-DPI variants cleanly on an ephemeral port
		// and seamlessly hot-swap the active Xray instance on LocalSocksAddr.
		if isAutoRegime && len(candidates) > 1 && attempt == primaryProbesLimit && e.running.Load() && time.Now().Before(deadline) {
			socksListenHost, sockPort := splitHostPortWithDefault(e.profile.LocalSocksAddr, "127.0.0.1", 10808)
			if sockPort > 0 {
				for _, cand := range candidates[1:] {
					if !e.running.Load() || !time.Now().Before(deadline) {
						break
					}
					e.activeTransport.Store("خودکار V2Ray: آزمایش مسیر " + cand.Label + "...")
					ap, apErr := allocateFreeLoopbackAddrPort()
					if apErr != nil {
						continue
					}
					probeCfgJSON := prepareXrayConfigForEngineWithDnsOptions(cand.ConfigJSON, "127.0.0.1", int(ap.Port()), "", "", "", 0, e.profile.AdBlocker, domesticSplit, e.profile.xrayDnsPolicy())
					xcfg, loadErr := xraycore.LoadConfig("json", strings.NewReader(probeCfgJSON))
					if loadErr != nil {
						continue
					}
					probeSrv, newErr := xraycore.New(xcfg)
					if newErr != nil {
						continue
					}
					if sErr := probeSrv.Start(); sErr != nil {
						_ = probeSrv.Close()
						continue
					}
					pErr := probeSocks5Target(ap.String(), "cp.cloudflare.com", 80, "", 4500*time.Millisecond)
					if pErr != nil && e.running.Load() {
						pErr = probeSocks5Target(ap.String(), "1.1.1.1", 443, "cloudflare-dns.com", 4500*time.Millisecond)
					}
					_ = probeSrv.Close()
					if pErr == nil && e.running.Load() {
						// Hot-swap active Xray listener on original LocalSocksAddr port
						e.mu.Lock()
						oldSrv := e.xrayServer
						e.xrayServer = nil
						e.mu.Unlock()
						if oldSrv != nil {
							_ = oldSrv.Close()
						}
						internalTunPort := 0
						if strings.TrimSpace(e.internalSocksAddr) != "" {
							_, internalTunPort = splitHostPortWithDefault(e.internalSocksAddr, "127.0.0.1", 0)
						}
						finalCfgJSON := prepareXrayConfigForEngineWithDnsOptions(
							cand.ConfigJSON,
							socksListenHost,
							sockPort,
							e.profile.LocalHttpAddr,
							e.profile.ProxyAuthUser,
							e.profile.ProxyAuthPass,
							internalTunPort,
							e.profile.AdBlocker,
							domesticSplit,
							e.profile.xrayDnsPolicy(),
						)
						if fCfg, fLoadErr := xraycore.LoadConfig("json", strings.NewReader(finalCfgJSON)); fLoadErr == nil {
							if fSrv, fNewErr := xraycore.New(fCfg); fNewErr == nil {
								if fStartErr := fSrv.Start(); fStartErr == nil {
									e.mu.Lock()
									if e.running.Load() {
										e.xrayServer = fSrv
										e.mu.Unlock()
										e.markConnected(fmt.Sprintf("V2Ray خودکار/%s", cand.Label), false)
										return
									}
									e.mu.Unlock()
									_ = fSrv.Close()
								} else {
									_ = fSrv.Close()
								}
							}
						}
					}
				}
			}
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

// evaluateMultiPingStability checks two consecutive probe delays to reject erratic/spiking nodes.
// A node with steady latency (e.g., 300ms then 600ms) is marked stable=true, whereas a huge spike
// (e.g., 120ms then 2600ms or a second-probe timeout) is marked stable=false.
func evaluateMultiPingStability(ping1Ms, ping2Ms int64) (avgMs int64, jitterMs int64, stable bool) {
	if ping1Ms <= 0 || ping2Ms <= 0 {
		best := ping1Ms
		if ping2Ms > best {
			best = ping2Ms
		}
		if best < 0 {
			best = -1
		}
		return best, 0, false
	}
	minP, maxP := ping1Ms, ping2Ms
	if minP > maxP {
		minP, maxP = maxP, minP
	}
	avgMs = (ping1Ms + ping2Ms + 1) / 2
	if avgMs < 1 {
		avgMs = 1
	}
	jitterMs = maxP - minP
	spikeLimit := minP * 3
	if minP+750 > spikeLimit {
		spikeLimit = minP + 750
	}
	stable = maxP <= 2000 && maxP <= spikeLimit
	return avgMs, jitterMs, stable
}

func resolveProbeTimeoutMs(requestedMs int64) time.Duration {
	if requestedMs <= 0 {
		return 4500 * time.Millisecond
	}
	if requestedMs < 1200 {
		requestedMs = 1200
	} else if requestedMs > 8000 {
		requestedMs = 8000
	}
	return time.Duration(requestedMs) * time.Millisecond
}

func buildDownloadRequest(hostHdr, path, rangeHdr string) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n", path, hostHdr))
	if strings.TrimSpace(rangeHdr) != "" {
		b.WriteString(fmt.Sprintf("Range: %s\r\n", strings.TrimSpace(rangeHdr)))
	}
	b.WriteString("Accept-Encoding: identity\r\nUser-Agent: RAMVPN\r\nConnection: close\r\n\r\n")
	return b.String()
}

// TestProxyDelayJSON spins up an isolated ephemeral proxy/tunnel instance and probes real end-to-end delay (and optional throughput/multi-ping stability).
func TestProxyDelayJSON(profileJSON string) string {
	var modeProbe struct {
		Mode           string `json:"mode"`
		WgEndpoint     string `json:"wg_endpoint"`
		XrayConfigJSON string `json:"xray_config_json"`
	}
	if err := json.Unmarshal([]byte(profileJSON), &modeProbe); err == nil {
		if isIkev2Mode(modeProbe.Mode) {
			return testIkev2DelayJSON(profileJSON)
		}
		if isAnyTlsEngineMode(modeProbe.Mode) {
			return testAnyTlsDelayJSON(profileJSON)
		}
		if isSnellEngineMode(modeProbe.Mode) {
			return testSnellDelayJSON(profileJSON)
		}
		if isWireguardEngineMode(modeProbe.Mode) || strings.TrimSpace(modeProbe.WgEndpoint) != "" {
			return testWireguardDelayJSON(profileJSON)
		}
		rawCandidate := strings.TrimSpace(modeProbe.XrayConfigJSON)
		if rawCandidate == "" {
			rawCandidate = profileJSON
		}
		if cfgMap, ok := unwrapCustomXrayConfigMap(rawCandidate); ok && cfgMap != nil {
			if outbounds, okOut := cfgMap["outbounds"].([]any); okOut && len(outbounds) > 0 {
				if firstOb, okOb := outbounds[0].(map[string]any); okOb && firstOb != nil {
					p, _ := firstOb["protocol"].(string)
					t, _ := firstOb["type"].(string)
					if isWireguardEngineMode(p) || isWireguardEngineMode(t) {
						return testWireguardDelayJSON(profileJSON)
					}
				}
			}
		}
	}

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
	encodeResp := func(ok bool, ms, d1, d2, jitter, speedKBps int64, stable bool, errStr string) string {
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

	var rawXray string
	var wantSpeedTest bool
	var wantStabilityCheck bool
	var requestedProbeTimeoutMs int64
	cleanInput := sanitizeXrayJSONText(profileJSON)
	var wrapper struct {
		XrayConfigJSON string `json:"xray_config_json"`
		SpeedTest      bool   `json:"speed_test"`
		StabilityCheck bool   `json:"stability_check"`
		ProbeTimeoutMs int64  `json:"probe_timeout_ms"`
	}
	if err := json.Unmarshal([]byte(cleanInput), &wrapper); err == nil && strings.TrimSpace(wrapper.XrayConfigJSON) != "" {
		rawXray = wrapper.XrayConfigJSON
		wantSpeedTest = wrapper.SpeedTest
		wantStabilityCheck = wrapper.StabilityCheck
		requestedProbeTimeoutMs = wrapper.ProbeTimeoutMs
	} else {
		rawXray = cleanInput
		wantSpeedTest = wrapper.SpeedTest
		wantStabilityCheck = wrapper.StabilityCheck
		requestedProbeTimeoutMs = wrapper.ProbeTimeoutMs
	}
	if strings.TrimSpace(rawXray) == "" {
		return encodeResp(false, -1, -1, -1, 0, 0, false, "empty xray config")
	}

	probeTimeout := resolveProbeTimeoutMs(requestedProbeTimeoutMs)
	fastScanMode := requestedProbeTimeoutMs > 0 && probeTimeout <= 2800*time.Millisecond

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return encodeResp(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	prepared := prepareXrayConfigForEngine(rawXray, port)
	xcfg, err := xraycore.LoadConfig("json", strings.NewReader(prepared))
	if err != nil {
		return encodeResp(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	xsrv, err := xraycore.New(xcfg)
	if err != nil {
		return encodeResp(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	if err := xsrv.Start(); err != nil {
		_ = xsrv.Close()
		return encodeResp(false, -1, -1, -1, 0, 0, false, err.Error())
	}
	defer func() { _ = xsrv.Close() }()

	socksAddr := fmt.Sprintf("127.0.0.1:%d", port)
	probeRTT := func(host string, portNum uint16, sni string, timeout time.Duration) (int64, error) {
		t0 := time.Now()
		if err := probeSocks5Target(socksAddr, host, portNum, sni, timeout); err != nil {
			return -1, err
		}
		ms := time.Since(t0).Milliseconds()
		if ms < 1 {
			ms = 1
		}
		return ms, nil
	}

	p1Start := time.Now()
	delay1Ms, pErr1 := probeRTT("cp.cloudflare.com", 80, "", probeTimeout)
	if pErr1 != nil {
		// In fast scan mode, only retry secondary target if probe 1 failed quickly (not a full timeout on a dead node)
		if !fastScanMode || time.Since(p1Start) < probeTimeout-250*time.Millisecond {
			fbTimeout := probeTimeout
			if fbTimeout > 2600*time.Millisecond && fastScanMode {
				fbTimeout = 2600 * time.Millisecond
			}
			delay1Ms, pErr1 = probeRTT("1.1.1.1", 443, "cloudflare-dns.com", fbTimeout)
		}
	}
	if pErr1 != nil || delay1Ms <= 0 {
		errMsg := "probe failed"
		if pErr1 != nil {
			errMsg = pErr1.Error()
		}
		return encodeResp(false, -1, -1, -1, 0, 0, false, errMsg)
	}

	if !wantSpeedTest && !wantStabilityCheck {
		return encodeResp(true, delay1Ms, delay1Ms, delay1Ms, 0, 0, true, "")
	}

	// Second distinct probe verifies multi-ping stability (rejects erratic latency spikes)
	p2Start := time.Now()
	delay2Ms, pErr2 := probeRTT("www.gstatic.com", 80, "", probeTimeout)
	if pErr2 != nil {
		if !fastScanMode || time.Since(p2Start) < probeTimeout-250*time.Millisecond {
			delay2Ms, _ = probeRTT("1.1.1.1", 443, "cloudflare-dns.com", probeTimeout)
		}
	}
	avgMs, jitterMs, stable := evaluateMultiPingStability(delay1Ms, delay2Ms)

	var speedKBps int64
	if wantSpeedTest {
		speedTimeout := 5000 * time.Millisecond
		if fastScanMode {
			speedTimeout = 3600 * time.Millisecond
		}
		speedKBps = measureSocks5DownloadKBps(socksAddr, 524288, speedTimeout)
	}
	return encodeResp(true, avgMs, delay1Ms, delay2Ms, jitterMs, speedKBps, stable, "")
}

func measureSocks5DownloadFromHostWithHeaders(socksAddr, dialAddr, hostHdr, path, rangeHdr string, useTLS bool, maxBytes int64, timeout time.Duration) int64 {
	dialTimeout := timeout / 2
	if dialTimeout < 1200*time.Millisecond {
		dialTimeout = 1200 * time.Millisecond
	} else if dialTimeout > 2400*time.Millisecond {
		dialTimeout = 2400 * time.Millisecond
	}
	rawConn, err := dialViaSocks5(socksAddr, dialAddr, dialTimeout)
	if err != nil {
		return 0
	}
	var c net.Conn = rawConn
	if useTLS {
		tConn := tls.Client(rawConn, &tls.Config{
			ServerName: hostHdr,
			MinVersion: tls.VersionTLS12,
		})
		_ = tConn.SetDeadline(time.Now().Add(timeout))
		if hErr := tConn.Handshake(); hErr != nil {
			_ = tConn.Close()
			return 0
		}
		c = tConn
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	req := buildDownloadRequest(hostHdr, path, rangeHdr)
	if _, err := io.WriteString(c, req); err != nil {
		return 0
	}
	start := time.Now()
	buf := make([]byte, 32768)
	headerBuf := make([]byte, 0, 2048)
	headerDone := false
	var bodyBytes int64
	for bodyBytes < maxBytes {
		n, rErr := c.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if !headerDone {
				headerBuf = append(headerBuf, chunk...)
				if idx := bytes.Index(headerBuf, []byte("\r\n\r\n")); idx >= 0 {
					headerStr := string(headerBuf[:idx])
					if !strings.Contains(headerStr, " 200 ") && !strings.Contains(headerStr, " 206 ") {
						return 0
					}
					headerDone = true
					start = time.Now()
					rem := len(headerBuf) - (idx + 4)
					if rem > 0 {
						bodyBytes += int64(rem)
					}
					headerBuf = nil
				} else if len(headerBuf) > 8192 {
					return 0
				}
			} else {
				bodyBytes += int64(n)
			}
		}
		if rErr != nil {
			break
		}
	}
	if !headerDone || bodyBytes < 16384 {
		return 0
	}
	elapsedMs := time.Since(start).Milliseconds()
	if elapsedMs < 1 {
		elapsedMs = 1
	}
	kbps := (bodyBytes * 1000) / (elapsedMs * 1024)
	if kbps < 1 {
		kbps = 1
	}
	return kbps
}

func measureSocks5DownloadFromHost(socksAddr, dialAddr, hostHdr, path string, useTLS bool, maxBytes int64, timeout time.Duration) int64 {
	return measureSocks5DownloadFromHostWithHeaders(socksAddr, dialAddr, hostHdr, path, "", useTLS, maxBytes, timeout)
}

func measureSocks5DownloadKBps(socksAddr string, maxBytes int64, timeout time.Duration) int64 {
	if maxBytes <= 0 {
		maxBytes = 524288
	}
	rangeEnd := maxBytes - 1
	rangeHdr := fmt.Sprintf("bytes=0-%d", rangeEnd)
	targets := []struct {
		dialAddr string
		hostHdr  string
		path     string
		rangeHdr string
		useTLS   bool
	}{
		{"cachefly.cachefly.net:80", "cachefly.cachefly.net", "/10mb.test", rangeHdr, false},
		{"speed.cloudflare.com:80", "speed.cloudflare.com", fmt.Sprintf("/__down?bytes=%d", maxBytes), "", false},
		{"proof.ovh.net:80", "proof.ovh.net", "/files/1Mb.dat", rangeHdr, false},
		{"speed.cloudflare.com:443", "speed.cloudflare.com", fmt.Sprintf("/__down?bytes=%d", maxBytes), "", true},
	}

	overallDeadline := time.Now().Add(timeout + 1200*time.Millisecond)
	for idx, target := range targets {
		rem := time.Until(overallDeadline)
		if idx > 0 && rem < 1200*time.Millisecond {
			break
		}
		attemptTimeout := timeout
		if attemptTimeout > rem {
			attemptTimeout = rem
		}
		if kbps := measureSocks5DownloadFromHostWithHeaders(
			socksAddr,
			target.dialAddr,
			target.hostHdr,
			target.path,
			target.rangeHdr,
			target.useTLS,
			maxBytes,
			attemptTimeout,
		); kbps > 0 {
			return kbps
		}
	}
	return 0
}

// sanitizeXrayJSONText strips UTF-8 BOM, JSONC comments (// and /* */), and trailing commas outside string literals.
func sanitizeXrayJSONText(raw string) string {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "\uFEFF")
	if strings.HasPrefix(s, "```") {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			s = strings.TrimSpace(s[nl+1:])
		}
		if endIdx := strings.LastIndex(s, "```"); endIdx >= 0 {
			s = strings.TrimSpace(s[:endIdx])
		}
	}
	if s == "" {
		return ""
	}
	var noComments strings.Builder
	noComments.Grow(len(s))
	inString := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inString {
			noComments.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			noComments.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(s) {
			if s[i+1] == '/' {
				i += 2
				for i < len(s) && s[i] != '\n' {
					i++
				}
				if i < len(s) && s[i] == '\n' {
					noComments.WriteByte('\n')
				}
				continue
			}
			if s[i+1] == '*' {
				i += 2
				for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
					i++
				}
				i++
				continue
			}
		}
		noComments.WriteByte(c)
	}

	cleaned := noComments.String()
	var out strings.Builder
	out.Grow(len(cleaned))
	inString = false
	escaped = false
	for i := 0; i < len(cleaned); i++ {
		c := cleaned[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(cleaned) && (cleaned[j] == ' ' || cleaned[j] == '\t' || cleaned[j] == '\r' || cleaned[j] == '\n') {
				j++
			}
			if j < len(cleaned) && (cleaned[j] == '}' || cleaned[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return strings.TrimSpace(out.String())
}

func jsonToInt(v any, fallback int) int {
	switch tv := v.(type) {
	case float64:
		if tv > 0 {
			return int(tv)
		}
	case int:
		if tv > 0 {
			return tv
		}
	case int64:
		if tv > 0 {
			return int(tv)
		}
	case string:
		if p, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil && p > 0 {
			return p
		}
	}
	return fallback
}

func normalizeRealityShortIdGo(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range raw {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			b.WriteRune(r)
			if b.Len() >= 16 {
				break
			}
		}
	}
	return b.String()
}

func extractSingBoxEchConfigGo(tlsMap map[string]any) string {
	echMap, ok := tlsMap["ech"].(map[string]any)
	if !ok || echMap == nil {
		return ""
	}
	if en, _ := echMap["enabled"].(bool); !en {
		return ""
	}
	if cfgStr, okS := echMap["config"].(string); okS {
		return strings.TrimSpace(cfgStr)
	}
	if cfgArr, okA := echMap["config"].([]any); okA && len(cfgArr) > 0 {
		parts := make([]string, 0, len(cfgArr))
		for _, item := range cfgArr {
			if s, okS := item.(string); okS {
				if t := strings.TrimSpace(s); t != "" {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func convertSingBoxOutboundToXray(ob map[string]any) (map[string]any, bool) {
	if ob == nil {
		return nil, false
	}
	if p, _ := ob["protocol"].(string); strings.TrimSpace(p) != "" {
		return ob, false
	}
	sbType, _ := ob["type"].(string)
	sbType = strings.ToLower(strings.TrimSpace(sbType))
	if sbType == "" {
		return ob, false
	}
	tag, _ := ob["tag"].(string)
	if strings.TrimSpace(tag) == "" {
		tag = "proxy"
	}
	switch sbType {
	case "direct", "freedom":
		return map[string]any{"tag": tag, "protocol": "freedom"}, true
	case "block", "blackhole":
		return map[string]any{"tag": tag, "protocol": "blackhole"}, true
	case "dns":
		return map[string]any{"tag": tag, "protocol": "dns"}, true
	}
	server, _ := ob["server"].(string)
	server = strings.TrimSpace(server)
	port := jsonToInt(ob["server_port"], 443)
	if server == "" {
		return ob, false
	}

	xrayOut := map[string]any{"tag": tag}
	ssPluginNet, ssPluginSec, ssPluginHost, ssPluginSni, ssPluginPath, ssPluginService, ssPluginAlpn, ssPluginFp := "", "", "", "", "", "", "", ""
	switch sbType {
	case "vless":
		xrayOut["protocol"] = "vless"
		uuid, _ := ob["uuid"].(string)
		enc, _ := ob["encryption"].(string)
		encVal := "none"
		if isValidVlessEncryption(enc) {
			encVal = strings.TrimSpace(enc)
		}
		user := map[string]any{
			"id":         strings.TrimSpace(uuid),
			"encryption": encVal,
		}
		if flow, _ := ob["flow"].(string); strings.TrimSpace(flow) != "" {
			user["flow"] = strings.TrimSpace(flow)
		}
		xrayOut["settings"] = map[string]any{
			"vnext": []any{map[string]any{
				"address": server,
				"port":    port,
				"users":   []any{user},
			}},
		}
	case "vmess":
		xrayOut["protocol"] = "vmess"
		uuid, _ := ob["uuid"].(string)
		sec, _ := ob["security"].(string)
		if strings.TrimSpace(sec) == "" {
			sec = "auto"
		}
		xrayOut["settings"] = map[string]any{
			"vnext": []any{map[string]any{
				"address": server,
				"port":    port,
				"users": []any{map[string]any{
					"id":       strings.TrimSpace(uuid),
					"alterId":  jsonToInt(ob["alter_id"], 0),
					"security": sec,
				}},
			}},
		}
	case "trojan":
		xrayOut["protocol"] = "trojan"
		pw, _ := ob["password"].(string)
		xrayOut["settings"] = map[string]any{
			"servers": []any{map[string]any{
				"address":  server,
				"port":     port,
				"password": pw,
			}},
		}
	case "shadowsocks", "ss":
		xrayOut["protocol"] = "shadowsocks"
		pw, _ := ob["password"].(string)
		method, _ := ob["method"].(string)
		method = normalizeShadowsocksMethodGo(method)
		srvMap := map[string]any{
			"address":  server,
			"port":     port,
			"method":   method,
			"password": pw,
		}
		if uotBool, okU := ob["udp_over_tcp"].(bool); okU && uotBool {
			srvMap["uot"] = true
		} else if uotMap, okUM := ob["udp_over_tcp"].(map[string]any); okUM {
			if en, _ := uotMap["enabled"].(bool); en {
				srvMap["uot"] = true
			}
		}
		xrayOut["settings"] = map[string]any{
			"servers": []any{srvMap},
		}
		pName, _ := ob["plugin"].(string)
		pOptsRaw, _ := ob["plugin_opts"].(string)
		pName = strings.ToLower(strings.TrimSpace(pName))
		pOptsRaw = strings.TrimSpace(pOptsRaw)
		if pName != "" && pOptsRaw != "" {
			pOpts := map[string]string{}
			for _, seg := range strings.Split(pOptsRaw, ";") {
				if idx := strings.IndexByte(seg, '='); idx > 0 {
					k := strings.ToLower(strings.TrimSpace(seg[:idx]))
					v := strings.TrimSpace(seg[idx+1:])
					pOpts[k] = v
				} else if t := strings.ToLower(strings.TrimSpace(seg)); t != "" {
					pOpts[t] = "true"
				}
			}
			if strings.Contains(pName, "v2ray-plugin") {
				switch strings.ToLower(pOpts["mode"]) {
				case "grpc":
					ssPluginNet = "grpc"
				case "quic":
					ssPluginNet = "quic"
				default:
					ssPluginNet = "ws"
				}
				if tv, okT := pOpts["tls"]; okT && tv != "false" && tv != "0" && tv != "no" {
					ssPluginSec = "tls"
				}
				ssPluginHost = pOpts["host"]
				ssPluginSni = pOpts["sni"]
				if ssPluginSni == "" {
					ssPluginSni = ssPluginHost
				}
				ssPluginAlpn = pOpts["alpn"]
				ssPluginFp = pOpts["fp"]
				ssPluginService = pOpts["servicename"]
				if ssPluginService == "" {
					ssPluginService = pOpts["service-name"]
				}
				if p := pOpts["path"]; p != "" {
					if !strings.HasPrefix(p, "/") {
						p = "/" + p
					}
					ssPluginPath = p
				}
			} else if strings.Contains(pName, "obfs") && strings.EqualFold(pOpts["obfs"], "tls") {
				ssPluginSni = pOpts["obfs-host"]
			}
		}
	case "socks", "http":
		xrayOut["protocol"] = sbType
		srv := map[string]any{"address": server, "port": port}
		if u, _ := ob["username"].(string); u != "" {
			pw, _ := ob["password"].(string)
			srv["users"] = []any{map[string]any{"user": u, "pass": pw}}
		}
		xrayOut["settings"] = map[string]any{"servers": []any{srv}}
	default:
		return ob, false
	}

	stream := map[string]any{"network": "tcp", "security": "none"}
	tlsMap, hasTlsMap := ob["tls"].(map[string]any)
	if hasTlsMap && tlsMap != nil {
		enabled, _ := tlsMap["enabled"].(bool)
		if enabled {
			sni, _ := tlsMap["server_name"].(string)
			fp := ""
			if utls, okU := tlsMap["utls"].(map[string]any); okU {
				utlsEn := true
				if b, hasEn := utls["enabled"].(bool); hasEn {
					utlsEn = b
				}
				if utlsEn {
					if f, _ := utls["fingerprint"].(string); f != "" {
						fp = f
					}
				}
			}
			echCfg := extractSingBoxEchConfigGo(tlsMap)
			if realityMap, okR := tlsMap["reality"].(map[string]any); okR && realityMap != nil && realityMap["enabled"] == true {
				stream["security"] = "reality"
				pub, _ := realityMap["public_key"].(string)
				sid, _ := realityMap["short_id"].(string)
				if fp == "" {
					fp = "chrome"
				}
				stream["realitySettings"] = map[string]any{
					"serverName":  sni,
					"fingerprint": fp,
					"publicKey":   pub,
					"shortId":     normalizeRealityShortIdGo(sid),
					"spiderX":     "/",
				}
			} else {
				stream["security"] = "tls"
				insec, _ := tlsMap["insecure"].(bool)
				tlsSet := map[string]any{
					"serverName":    sni,
					"allowInsecure": insec,
				}
				if alpn, okA := tlsMap["alpn"].([]any); okA && len(alpn) > 0 {
					tlsSet["alpn"] = alpn
				}
				if fp != "" {
					tlsSet["fingerprint"] = fp
				}
				if echCfg != "" {
					tlsSet["echConfigList"] = echCfg
				}
				stream["tlsSettings"] = tlsSet
			}
		}
	} else if ssPluginSec == "tls" {
		stream["security"] = "tls"
		sni := ssPluginSni
		if sni == "" {
			sni = server
		}
		tlsSet := map[string]any{"serverName": sni}
		if ssPluginFp != "" {
			tlsSet["fingerprint"] = ssPluginFp
		}
		if ssPluginAlpn != "" {
			var arr []any
			for _, part := range strings.Split(ssPluginAlpn, ",") {
				if t := strings.TrimSpace(part); t != "" {
					arr = append(arr, t)
				}
			}
			if len(arr) > 0 {
				tlsSet["alpn"] = arr
			}
		}
		stream["tlsSettings"] = tlsSet
	} else if sbType == "trojan" {
		stream["security"] = "tls"
		stream["tlsSettings"] = map[string]any{"serverName": server}
	}

	if trMap, ok := ob["transport"].(map[string]any); ok && trMap != nil {
		trType, _ := trMap["type"].(string)
		trType = strings.ToLower(strings.TrimSpace(trType))
		path, _ := trMap["path"].(string)
		if path == "" {
			path = "/"
		}
		switch trType {
		case "ws":
			stream["network"] = "ws"
			if maxEd := jsonToInt(trMap["max_early_data"], 0); maxEd > 0 && !strings.Contains(path, "ed=") {
				sep := "?"
				if strings.Contains(path, "?") {
					sep = "&"
				}
				path = fmt.Sprintf("%s%sed=%d", path, sep, maxEd)
			}
			wsSet := map[string]any{"path": path}
			if hdrs, okH := trMap["headers"].(map[string]any); okH && len(hdrs) > 0 {
				normHdrs := map[string]any{}
				for k, v := range hdrs {
					if strings.EqualFold(k, "host") {
						if arr, okA := v.([]any); okA && len(arr) > 0 {
							normHdrs["Host"] = arr[0]
						} else {
							normHdrs["Host"] = v
						}
					} else {
						normHdrs[k] = v
					}
				}
				wsSet["headers"] = normHdrs
			}
			stream["wsSettings"] = wsSet
		case "grpc":
			stream["network"] = "grpc"
			sn, _ := trMap["service_name"].(string)
			grpcSet := map[string]any{"serviceName": sn}
			if auth, _ := trMap["authority"].(string); strings.TrimSpace(auth) != "" {
				grpcSet["authority"] = strings.TrimSpace(auth)
			}
			if pws, _ := trMap["permit_without_stream"].(bool); pws {
				grpcSet["multiMode"] = true
			}
			stream["grpcSettings"] = grpcSet
		case "http", "h2":
			stream["network"] = "xhttp"
			xhSet := map[string]any{"path": path, "mode": "stream-one"}
			if h, okH := trMap["host"].([]any); okH && len(h) > 0 {
				if hs, _ := h[0].(string); hs != "" {
					xhSet["host"] = hs
				}
			} else if hs, okS := trMap["host"].(string); okS && hs != "" {
				xhSet["host"] = hs
			}
			stream["xhttpSettings"] = xhSet
		case "httpupgrade":
			stream["network"] = "httpupgrade"
			huSet := map[string]any{"path": path}
			if hs, okS := trMap["host"].(string); okS && hs != "" {
				huSet["host"] = hs
			}
			stream["httpupgradeSettings"] = huSet
		case "xhttp", "splithttp":
			stream["network"] = "xhttp"
			xhSet := map[string]any{"path": path}
			if hs, okS := trMap["host"].(string); okS && hs != "" {
				xhSet["host"] = hs
			}
			if m, okM := trMap["mode"].(string); okM && m != "" {
				xhSet["mode"] = m
			}
			stream["xhttpSettings"] = xhSet
		}
	} else if ssPluginNet == "ws" {
		stream["network"] = "ws"
		p := ssPluginPath
		if p == "" {
			p = "/"
		}
		wsSet := map[string]any{"path": p}
		if ssPluginHost != "" {
			wsSet["headers"] = map[string]any{"Host": ssPluginHost}
		}
		stream["wsSettings"] = wsSet
	} else if ssPluginNet == "grpc" {
		stream["network"] = "grpc"
		sn := ssPluginService
		if sn == "" {
			sn = strings.TrimPrefix(ssPluginPath, "/")
		}
		stream["grpcSettings"] = map[string]any{"serviceName": sn}
	}
	xrayOut["streamSettings"] = stream
	return xrayOut, true
}

func isValidVlessEncryption(enc string) bool {
	trimmed := strings.TrimSpace(enc)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return trimmed == "none"
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "mlkem768x25519plus.") {
		parts := strings.Split(trimmed, ".")
		return len(parts) >= 4
	}
	return false
}

func parseJSONObjectString(raw string) (map[string]any, bool) {
	cleaned := strings.TrimSpace(raw)
	if !strings.HasPrefix(cleaned, "{") {
		return nil, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(cleaned), &m); err != nil || len(m) == 0 {
		return nil, false
	}
	return m, true
}

func normalizeXrayOutboundForEngine(ob map[string]any) map[string]any {
	if ob == nil {
		return ob
	}
	if converted, didConvert := convertSingBoxOutboundToXray(ob); didConvert {
		ob = converted
	}
	proto, _ := ob["protocol"].(string)
	normProto := strings.ToLower(strings.TrimSpace(proto))
	if normProto != "" {
		ob["protocol"] = normProto
	}
	stream, _ := ob["streamSettings"].(map[string]any)
	netName := "tcp"
	secName := "none"
	if stream != nil {
		if n, _ := stream["network"].(string); strings.TrimSpace(n) != "" {
			netName = strings.ToLower(strings.TrimSpace(n))
			switch netName {
			case "raw":
				netName = "tcp"
			case "splithttp":
				netName = "xhttp"
			case "mkcp":
				netName = "kcp"
			case "http", "h2":
				// Xray v26 removed legacy http/h2 transports; migrate seamlessly to xhttp stream-one.
				netName = "xhttp"
				httpSet, _ := stream["httpSettings"].(map[string]any)
				if _, hasXhttp := stream["xhttpSettings"]; !hasXhttp {
					xhSet := map[string]any{"mode": "stream-one"}
					if httpSet != nil {
						if p, _ := httpSet["path"].(string); strings.TrimSpace(p) != "" {
							xhSet["path"] = p
						}
						if hosts, okH := httpSet["host"].([]any); okH && len(hosts) > 0 {
							if hs, _ := hosts[0].(string); hs != "" {
								xhSet["host"] = hs
							}
						} else if hs, okS := httpSet["host"].(string); okS && hs != "" {
							xhSet["host"] = hs
						}
					}
					stream["xhttpSettings"] = xhSet
				}
				delete(stream, "httpSettings")
			}
			stream["network"] = netName
		}
		if s, _ := stream["security"].(string); strings.TrimSpace(s) != "" {
			secName = strings.ToLower(strings.TrimSpace(s))
			stream["security"] = secName
		}

		// Migrate kcpSettings.header / kcpSettings.seed removed in Xray v26 -> finalmask.udp
		if kcpSet, okK := stream["kcpSettings"].(map[string]any); okK && kcpSet != nil {
			var udpMasks []any
			if seedStr, _ := kcpSet["seed"].(string); strings.TrimSpace(seedStr) != "" {
				udpMasks = append(udpMasks, map[string]any{
					"type":     "mkcp-aes128gcm",
					"settings": map[string]any{"password": strings.TrimSpace(seedStr)},
				})
			}
			if hdrMap, okH := kcpSet["header"].(map[string]any); okH && hdrMap != nil {
				if hType, _ := hdrMap["type"].(string); strings.TrimSpace(hType) != "" && !strings.EqualFold(hType, "none") {
					udpMasks = append(udpMasks, map[string]any{"type": strings.TrimSpace(hType)})
				}
			}
			delete(kcpSet, "header")
			delete(kcpSet, "seed")
			if len(udpMasks) > 0 {
				if _, hasFm := stream["finalmask"]; !hasFm {
					stream["finalmask"] = map[string]any{"udp": udpMasks}
				}
			}
		}

		// Clean finalmask: omit "default"/empty string; parse raw JSON object string cleanly
		if fmVal, hasFm := stream["finalmask"]; hasFm {
			switch tv := fmVal.(type) {
			case string:
				cleanFm := strings.TrimSpace(tv)
				if cleanFm == "" || strings.EqualFold(cleanFm, "default") || strings.EqualFold(cleanFm, "none") {
					delete(stream, "finalmask")
				} else if fmObj, okObj := parseJSONObjectString(cleanFm); okObj {
					stream["finalmask"] = fmObj
				} else {
					delete(stream, "finalmask")
				}
			case map[string]any:
				if len(tv) == 0 {
					delete(stream, "finalmask")
				}
			default:
				if tv == nil {
					delete(stream, "finalmask")
				}
			}
		}

		// Normalize xhttpSettings.extra if passed as raw JSON string
		if xhSet, okX := stream["xhttpSettings"].(map[string]any); okX && xhSet != nil {
			if exVal, hasEx := xhSet["extra"]; hasEx {
				if exStr, okS := exVal.(string); okS {
					if exObj, okObj := parseJSONObjectString(exStr); okObj {
						xhSet["extra"] = exObj
					} else {
						delete(xhSet, "extra")
					}
				} else if exVal == nil {
					delete(xhSet, "extra")
				}
			}
		}

		// Normalize Reality shortId and WS Host header capitalization for Xray v26
		if rSet, okR := stream["realitySettings"].(map[string]any); okR && rSet != nil {
			if sid, hasSid := rSet["shortId"].(string); hasSid {
				rSet["shortId"] = normalizeRealityShortIdGo(sid)
			}
		}
		if wsSet, okW := stream["wsSettings"].(map[string]any); okW && wsSet != nil {
			if hdrs, okH := wsSet["headers"].(map[string]any); okH && hdrs != nil {
				for k, v := range hdrs {
					if strings.EqualFold(k, "host") && k != "Host" {
						delete(hdrs, k)
						if _, hasCanon := hdrs["Host"]; !hasCanon {
							hdrs["Host"] = v
						}
						break
					}
				}
			}
		}

		// Xray v26 removed allowInsecure (error after 2026-06-01) and verifyPeerCertInNames
		if tlsSet, okT := stream["tlsSettings"].(map[string]any); okT && tlsSet != nil {
			delete(tlsSet, "allowInsecure")
			if vNames, hasOld := tlsSet["verifyPeerCertInNames"]; hasOld {
				if arr, okArr := vNames.([]any); okArr && len(arr) > 0 {
					var joined []string
					for _, item := range arr {
						if s, okS := item.(string); okS && strings.TrimSpace(s) != "" {
							joined = append(joined, strings.TrimSpace(s))
						}
					}
					if len(joined) > 0 {
						if _, hasNew := tlsSet["verifyPeerCertByName"]; !hasNew {
							tlsSet["verifyPeerCertByName"] = strings.Join(joined, ",")
						}
					}
				}
				delete(tlsSet, "verifyPeerCertInNames")
			}
			if fq, _ := tlsSet["echForceQuery"].(string); fq != "half" && fq != "full" {
				delete(tlsSet, "echForceQuery")
			}
			if cpStr, okCp := tlsSet["curvePreferences"].(string); okCp {
				parts := strings.Split(cpStr, ",")
				var arr []any
				for _, p := range parts {
					if tr := strings.TrimSpace(p); tr != "" {
						arr = append(arr, tr)
					}
				}
				if len(arr) > 0 {
					tlsSet["curvePreferences"] = arr
				} else {
					delete(tlsSet, "curvePreferences")
				}
			}
		}

		// Strip custom UI-only browserDialer / dialMode metadata if leaked into streamSettings
		delete(stream, "browserDialer")
		delete(stream, "dialMode")

		if normProto != "freedom" && normProto != "blackhole" && normProto != "dns" {
			sockopt, _ := stream["sockopt"].(map[string]any)
			if sockopt == nil {
				sockopt = map[string]any{}
				stream["sockopt"] = sockopt
			}
			if _, ok := sockopt["tcpNoDelay"]; !ok {
				sockopt["tcpNoDelay"] = true
			}
			if _, ok := sockopt["tcpKeepAliveInterval"]; !ok {
				sockopt["tcpKeepAliveInterval"] = 15
			}
		}
	}

	settings, _ := ob["settings"].(map[string]any)
	if settings == nil {
		return ob
	}
	if _, hasPort := settings["port"]; hasPort {
		settings["port"] = jsonToInt(settings["port"], 443)
	}
	if vnext, ok := settings["vnext"].([]any); ok {
		for _, item := range vnext {
			vMap, okM := item.(map[string]any)
			if !okM || vMap == nil {
				continue
			}
			vMap["port"] = jsonToInt(vMap["port"], 443)
			if users, okU := vMap["users"].([]any); okU {
				for _, uRaw := range users {
					uMap, okUm := uRaw.(map[string]any)
					if !okUm || uMap == nil {
						continue
					}
					if normProto == "vless" {
						// Xray v26 accepts "none" OR valid PQ mlkem768x25519plus.* encryption; blank/auto -> "none".
						enc, _ := uMap["encryption"].(string)
						trimmedEnc := strings.TrimSpace(enc)
						if isValidVlessEncryption(trimmedEnc) {
							uMap["encryption"] = trimmedEnc
						} else {
							uMap["encryption"] = "none"
						}
						if flow, _ := uMap["flow"].(string); flow != "" {
							cleanFlow := strings.TrimSpace(flow)
							if strings.EqualFold(cleanFlow, "none") || (netName != "tcp" && netName != "raw") || (secName != "tls" && secName != "reality") {
								delete(uMap, "flow")
							} else {
								uMap["flow"] = cleanFlow
							}
						}
					} else if normProto == "vmess" {
						if _, hasAid := uMap["alterId"]; hasAid {
							uMap["alterId"] = jsonToInt(uMap["alterId"], 0)
						}
						sec, _ := uMap["security"].(string)
						if strings.TrimSpace(sec) == "" {
							uMap["security"] = "auto"
						}
					}
				}
			}
		}
	}
	if servers, ok := settings["servers"].([]any); ok {
		for _, item := range servers {
			if sMap, okM := item.(map[string]any); okM && sMap != nil {
				sMap["port"] = jsonToInt(sMap["port"], 443)
				if normProto == "shadowsocks" {
					if mRaw, _ := sMap["method"].(string); strings.TrimSpace(mRaw) != "" {
						sMap["method"] = normalizeShadowsocksMethodGo(mRaw)
					}
				}
				if normProto == "socks" || normProto == "http" {
					if usersRaw, hasU := sMap["users"].([]any); hasU {
						filtered := make([]any, 0, len(usersRaw))
						for _, uRaw := range usersRaw {
							if uMap, okU := uRaw.(map[string]any); okU && uMap != nil {
								userStr, _ := uMap["user"].(string)
								passStr, _ := uMap["pass"].(string)
								if strings.TrimSpace(userStr) != "" || strings.TrimSpace(passStr) != "" {
									filtered = append(filtered, uMap)
								}
							}
						}
						if len(filtered) > 0 {
							sMap["users"] = filtered
						} else {
							delete(sMap, "users")
						}
					}
				}
			}
		}
	}
	return ob
}

func unwrapCustomXrayConfigMap(rawJSON string) (map[string]any, bool) {
	cleaned := sanitizeXrayJSONText(rawJSON)
	if cleaned == "" {
		return nil, false
	}
	var decoded any
	if err := json.Unmarshal([]byte(cleaned), &decoded); err != nil {
		return nil, false
	}

	var normalizeNode func(v any, depth int) (map[string]any, bool)
	normalizeNode = func(v any, depth int) (map[string]any, bool) {
		if depth > 4 || v == nil {
			return nil, false
		}
		switch typed := v.(type) {
		case []any:
			if len(typed) == 0 {
				return nil, false
			}
			if first, ok := typed[0].(map[string]any); ok {
				if _, hasOut := first["outbounds"]; hasOut {
					return first, true
				}
				if _, hasProto := first["protocol"]; hasProto {
					return map[string]any{"outbounds": typed}, true
				}
				if _, hasType := first["type"]; hasType {
					return map[string]any{"outbounds": typed}, true
				}
				return normalizeNode(first, depth+1)
			}
		case map[string]any:
			if _, hasOut := typed["outbounds"]; hasOut {
				return typed, true
			}
			if _, hasProto := typed["protocol"]; hasProto {
				return map[string]any{"outbounds": []any{typed}}, true
			}
			if tStr, _ := typed["type"].(string); tStr != "" {
				if _, hasSrv := typed["server"]; hasSrv {
					return map[string]any{"outbounds": []any{typed}}, true
				}
			}
			for _, key := range []string{"fullConfig", "config", "xray_config_json"} {
				if subVal, exists := typed[key]; exists && subVal != nil {
					if strVal, ok := subVal.(string); ok {
						if inner, ok2 := unwrapCustomXrayConfigMap(strVal); ok2 {
							return inner, true
						}
					} else if inner, ok2 := normalizeNode(subVal, depth+1); ok2 {
						return inner, true
					}
				}
			}
		}
		return nil, false
	}

	return normalizeNode(decoded, 0)
}

func splitHostPortWithDefault(rawAddr, defHost string, defPort int) (string, int) {
	clean := strings.TrimSpace(rawAddr)
	if clean == "" {
		return defHost, defPort
	}
	if host, portStr, err := net.SplitHostPort(clean); err == nil {
		h := strings.TrimSpace(host)
		if h == "" {
			h = defHost
		}
		p, pErr := strconv.Atoi(strings.TrimSpace(portStr))
		if pErr != nil || p <= 0 || p > 65535 {
			p = defPort
		}
		return h, p
	}
	if p, pErr := strconv.Atoi(clean); pErr == nil && p > 0 && p <= 65535 {
		return defHost, p
	}
	return clean, defPort
}

func loopbackDialAddr(listenAddr string) string {
	h, p := splitHostPortWithDefault(listenAddr, "127.0.0.1", 10808)
	if h == "" || h == "0.0.0.0" || h == "::" || h == "[::]" {
		h = "127.0.0.1"
	}
	return net.JoinHostPort(h, strconv.Itoa(p))
}

func (e *Engine) activeInternalSocksAddr() (string, string, string) {
	if e == nil {
		return "127.0.0.1:10808", "", ""
	}
	if strings.TrimSpace(e.internalSocksAddr) != "" {
		return e.internalSocksAddr, "", ""
	}
	return loopbackDialAddr(e.profile.LocalSocksAddr), e.profile.ProxyAuthUser, e.profile.ProxyAuthPass
}

func prepareXrayConfigForEngine(rawJSON string, overridePort int) string {
	return prepareXrayConfigForEngineWithAllOptions(rawJSON, overridePort, false, false)
}

func prepareXrayConfigForEngineWithOptions(rawJSON string, overridePort int, adBlocker bool) string {
	return prepareXrayConfigForEngineWithAllOptions(rawJSON, overridePort, adBlocker, false)
}

func prepareXrayConfigForEngineWithAllOptions(rawJSON string, overridePort int, adBlocker bool, domesticSplit bool) string {
	return prepareXrayConfigForEngineWithProxyOptions(rawJSON, "127.0.0.1", overridePort, "", "", "", 0, adBlocker, domesticSplit)
}

type xrayDnsPolicy struct {
	CustomDnsEnabled bool
	CustomDns        string
	AiUnlockEnabled  bool
	AiUnlockDns      string
}

func (p ClientProfile) xrayDnsPolicy() xrayDnsPolicy {
	return xrayDnsPolicy{
		CustomDnsEnabled: p.CustomDnsEnabled,
		CustomDns:        p.CustomDns,
		AiUnlockEnabled:  p.AiUnlockEnabled,
		AiUnlockDns:      p.AiUnlockDns,
	}
}

func prepareXrayConfigForEngineWithProxyOptions(
	rawJSON string,
	socksListen string,
	overridePort int,
	httpAddr string,
	authUser string,
	authPass string,
	internalTunPort int,
	adBlocker bool,
	domesticSplit bool,
) string {
	return prepareXrayConfigForEngineWithDnsOptions(
		rawJSON,
		socksListen,
		overridePort,
		httpAddr,
		authUser,
		authPass,
		internalTunPort,
		adBlocker,
		domesticSplit,
		xrayDnsPolicy{},
	)
}

func prepareXrayConfigForEngineWithDnsOptions(
	rawJSON string,
	socksListen string,
	overridePort int,
	httpAddr string,
	authUser string,
	authPass string,
	internalTunPort int,
	adBlocker bool,
	domesticSplit bool,
	dnsPolicy xrayDnsPolicy,
) string {
	cfg, ok := unwrapCustomXrayConfigMap(rawJSON)
	if !ok || cfg == nil {
		return rawJSON
	}

	// Remove log file paths (e.g. /var/log/xray/access.log) that crash on Android read-only filesystems.
	if logMap, hasLog := cfg["log"].(map[string]any); hasLog && logMap != nil {
		delete(logMap, "access")
		delete(logMap, "error")
		if _, hasLvl := logMap["loglevel"]; !hasLvl {
			logMap["loglevel"] = "error"
		}
	}

	// Ensure high-throughput Xray bufferSize (512 KB instead of 16 KB default) and clean timeouts.
	policyMap, _ := cfg["policy"].(map[string]any)
	if policyMap == nil {
		policyMap = map[string]any{}
		cfg["policy"] = policyMap
	}
	levelsMap, _ := policyMap["levels"].(map[string]any)
	if levelsMap == nil {
		levelsMap = map[string]any{}
		policyMap["levels"] = levelsMap
	}
	lvl0, _ := levelsMap["0"].(map[string]any)
	if lvl0 == nil {
		lvl0 = map[string]any{}
		levelsMap["0"] = lvl0
	}
	if _, hasHs := lvl0["handshake"]; !hasHs {
		lvl0["handshake"] = 8
	}
	if _, hasIdle := lvl0["connIdle"]; !hasIdle {
		lvl0["connIdle"] = 300
	}
	if _, hasBuf := lvl0["bufferSize"]; !hasBuf || jsonToInt(lvl0["bufferSize"], 0) < 512 {
		lvl0["bufferSize"] = 512
	}

	listenHost := strings.TrimSpace(socksListen)
	if listenHost == "" {
		listenHost = "127.0.0.1"
	}
	targetPort := 10808
	if overridePort > 0 {
		targetPort = overridePort
	}
	socksIpVal := listenHost
	if socksIpVal == "0.0.0.0" || socksIpVal == "::" || socksIpVal == "[::]" {
		socksIpVal = "127.0.0.1"
	}
	cleanAuthUser := strings.TrimSpace(authUser)
	applySocksAuth := func(settings map[string]any, allowAuth bool) {
		if allowAuth && cleanAuthUser != "" {
			settings["auth"] = "password"
			settings["accounts"] = []any{
				map[string]any{"user": cleanAuthUser, "pass": authPass},
			}
		} else {
			settings["auth"] = "noauth"
			delete(settings, "accounts")
		}
	}
	defaultSocksIn := func(tag string, host string, portVal int, allowAuth bool) map[string]any {
		ipField := host
		if ipField == "0.0.0.0" || ipField == "::" || ipField == "[::]" {
			ipField = "127.0.0.1"
		}
		settingsMap := map[string]any{
			"udp": true,
			"ip":  ipField,
		}
		applySocksAuth(settingsMap, allowAuth)
		return map[string]any{
			"tag":      tag,
			"listen":   host,
			"port":     portVal,
			"protocol": "socks",
			"settings": settingsMap,
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []any{"http", "tls", "quic"},
				"routeOnly":    true,
			},
		}
	}

	var updatedInbounds []any
	inbounds, hasIn := cfg["inbounds"].([]any)
	if !hasIn || len(inbounds) == 0 {
		updatedInbounds = []any{defaultSocksIn("socks-in", listenHost, targetPort, true)}
	} else {
		firstIn, ok := inbounds[0].(map[string]any)
		protoIn, _ := firstIn["protocol"].(string)
		if !ok || !strings.EqualFold(protoIn, "socks") {
			updatedInbounds = []any{defaultSocksIn("socks-in", listenHost, targetPort, true)}
		} else {
			firstIn["listen"] = listenHost
			if overridePort > 0 {
				firstIn["port"] = overridePort
			} else if _, hasPort := firstIn["port"]; !hasPort {
				firstIn["port"] = targetPort
			}
			if _, hasTag := firstIn["tag"]; !hasTag {
				firstIn["tag"] = "socks-in"
			}
			settingsIn, _ := firstIn["settings"].(map[string]any)
			if settingsIn == nil {
				settingsIn = map[string]any{}
			}
			applySocksAuth(settingsIn, true)
			settingsIn["udp"] = true
			settingsIn["ip"] = socksIpVal
			firstIn["settings"] = settingsIn
			updatedInbounds = []any{firstIn}
		}
	}
	if internalTunPort > 0 {
		updatedInbounds = append(updatedInbounds, defaultSocksIn("socks-tun-internal", "127.0.0.1", internalTunPort, false))
	}
	if strings.TrimSpace(httpAddr) != "" {
		httpHost, httpPort := splitHostPortWithDefault(httpAddr, listenHost, 10809)
		httpSettings := map[string]any{"allowTransparent": false}
		if cleanAuthUser != "" {
			httpSettings["accounts"] = []any{
				map[string]any{"user": cleanAuthUser, "pass": authPass},
			}
		}
		updatedInbounds = append(updatedInbounds, map[string]any{
			"tag":      "http-in",
			"listen":   httpHost,
			"port":     httpPort,
			"protocol": "http",
			"settings": httpSettings,
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []any{"http", "tls"},
				"routeOnly":    true,
			},
		})
	}
	cfg["inbounds"] = updatedInbounds

	primaryTag := ""
	primaryProto := ""
	serverHosts := make([]string, 0, 2)
	hasDirectTag := false
	hasBlockTag := false
	if outbounds, ok := cfg["outbounds"].([]any); ok {
		for idx, obRaw := range outbounds {
			ob, ok := obRaw.(map[string]any)
			if !ok {
				continue
			}
			ob = normalizeXrayOutboundForEngine(ob)
			outbounds[idx] = ob
			tag, _ := ob["tag"].(string)
			proto, _ := ob["protocol"].(string)
			if tag == "direct" {
				hasDirectTag = true
			}
			if tag == "block" {
				hasBlockTag = true
			}
			if proto != "freedom" && proto != "blackhole" && proto != "dns" {
				if strings.TrimSpace(tag) == "" {
					tag = "proxy"
					ob["tag"] = tag
				}
				if primaryTag == "" || tag == "proxy" {
					primaryTag = tag
					primaryProto = proto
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
			if addrTop, ok := settings["address"].(string); ok && addrTop != "" {
				serverHosts = append(serverHosts, addrTop)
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
		if !hasDirectTag {
			outbounds = append(outbounds, map[string]any{"tag": "direct", "protocol": "freedom"})
		}
		if !hasBlockTag {
			outbounds = append(outbounds, map[string]any{"tag": "block", "protocol": "blackhole"})
		}
		cfg["outbounds"] = outbounds
	}
	if primaryTag == "" {
		primaryTag = "proxy"
	}

	isSocksOrHttpUpstream := primaryProto == "socks" || primaryProto == "http"

	hasCustomDns := dnsPolicy.CustomDnsEnabled && strings.TrimSpace(dnsPolicy.CustomDns) != ""
	// Ensure domestic DNS servers resolve via direct when domesticSplit is enabled so Iranian domains never leak foreign CDN IPs.
	if domesticSplit || len(serverHosts) > 0 || hasCustomDns || dnsPolicy.AiUnlockEnabled {
		dnsMap, _ := cfg["dns"].(map[string]any)
		if dnsMap == nil {
			if isSocksOrHttpUpstream {
				dnsMap = map[string]any{"queryStrategy": "UseIPv4", "servers": []any{"tcp://1.1.1.1", "tcp://8.8.8.8"}}
			} else {
				dnsMap = map[string]any{"queryStrategy": "UseIPv4", "servers": []any{"tcp://1.1.1.1", "tcp://8.8.8.8", "1.1.1.1"}}
			}
			cfg["dns"] = dnsMap
		} else if isSocksOrHttpUpstream {
			if srvList, okS := dnsMap["servers"].([]any); okS {
				tcpOnly := make([]any, 0, len(srvList))
				for _, sItem := range srvList {
					if strS, isStr := sItem.(string); isStr {
						if strS == "1.1.1.1" || strS == "8.8.8.8" || strS == "9.9.9.9" {
							continue
						}
					}
					tcpOnly = append(tcpOnly, sItem)
				}
				if len(tcpOnly) == 0 {
					tcpOnly = []any{"tcp://1.1.1.1", "tcp://8.8.8.8"}
				}
				dnsMap["servers"] = tcpOnly
			}
		}
		if _, exists := dnsMap["tag"]; !exists {
			dnsMap["tag"] = "dns-internal"
		}
		if len(serverHosts) > 0 {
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
		if domesticSplit {
			domList := make([]any, 0, len(defaultIranianDirectDomains))
			for _, d := range defaultIranianDirectDomains {
				if strings.HasPrefix(d, ".") {
					domList = append(domList, "domain:"+strings.TrimPrefix(d, "."))
				} else {
					domList = append(domList, "domain:"+d)
				}
			}
			srvList, _ := dnsMap["servers"].([]any)
			hasIranDnsSrv := false
			for _, sRaw := range srvList {
				if sMap, ok := sRaw.(map[string]any); ok {
					addr, _ := sMap["address"].(string)
					if addr == "178.22.122.100" || addr == "185.51.200.2" || addr == "217.218.155.155" {
						hasIranDnsSrv = true
						break
					}
				}
			}
			if !hasIranDnsSrv {
				srvList = append(srvList, map[string]any{
					"address": "178.22.122.100",
					"domains": domList,
				})
				dnsMap["servers"] = srvList
			}
		}
		if hasCustomDns {
			cIPs, cDoHs := parseCustomDnsSpec(dnsPolicy.CustomDns)
			customEntries := make([]any, 0, len(cIPs)+len(cDoHs))
			for _, u := range cDoHs {
				customEntries = append(customEntries, u)
			}
			for _, ip := range cIPs {
				if isSocksOrHttpUpstream {
					customEntries = append(customEntries, "tcp://"+ip)
				} else {
					customEntries = append(customEntries, ip)
				}
			}
			if len(customEntries) > 0 {
				srvList, _ := dnsMap["servers"].([]any)
				dnsMap["servers"] = append(customEntries, srvList...)
			}
		}
		if dnsPolicy.AiUnlockEnabled {
			aiDomainsAny := make([]any, 0, len(defaultAiUnlockDomains))
			for _, d := range defaultAiUnlockDomains {
				aiDomainsAny = append(aiDomainsAny, "domain:"+d)
			}
			aiDnsAddr := "https://1.1.1.1/dns-query"
			if isSocksOrHttpUpstream {
				aiDnsAddr = "tcp://1.1.1.1"
			}
			if strings.TrimSpace(dnsPolicy.AiUnlockDns) != "" {
				aIPs, aDoHs := parseCustomDnsSpec(dnsPolicy.AiUnlockDns)
				if len(aDoHs) > 0 {
					aiDnsAddr = aDoHs[0]
				} else if len(aIPs) > 0 {
					if isSocksOrHttpUpstream {
						aiDnsAddr = "tcp://" + aIPs[0]
					} else {
						aiDnsAddr = aIPs[0]
					}
				}
			}
			srvList, _ := dnsMap["servers"].([]any)
			aiEntry := map[string]any{
				"address":       aiDnsAddr,
				"domains":       aiDomainsAny,
				"queryStrategy": "UseIPv4",
			}
			dnsMap["servers"] = append([]any{aiEntry}, srvList...)
		}
	}

	routingMap, _ := cfg["routing"].(map[string]any)
	if routingMap == nil {
		strategy := "IPIfNonMatch"
		if isSocksOrHttpUpstream {
			strategy = "AsIs"
		}
		routingMap = map[string]any{"domainStrategy": strategy, "rules": []any{}}
		cfg["routing"] = routingMap
	} else if isSocksOrHttpUpstream {
		routingMap["domainStrategy"] = "AsIs"
	}
	rulesList, _ := routingMap["rules"].([]any)
	hasDnsInternalRule := false
	hasDnsIranDirectRule := false
	hasCatchAllProxy := false
	for _, rRaw := range rulesList {
		rMap, ok := rRaw.(map[string]any)
		if !ok {
			continue
		}
		if inTags, ok := rMap["inboundTag"].([]any); ok {
			for _, it := range inTags {
				if it == "dns-internal" {
					if rMap["ip"] != nil && rMap["outboundTag"] == "direct" {
						hasDnsIranDirectRule = true
					} else if rMap["ip"] == nil {
						hasDnsInternalRule = true
					}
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
	// CRITICAL ORDER: Iran direct rules MUST precede the catch-all dns-internal->proxy and catch-all tcp,udp->proxy rules!
	if domesticSplit {
		domList := make([]any, 0, len(defaultIranianDirectDomains))
		for _, d := range defaultIranianDirectDomains {
			if strings.HasPrefix(d, ".") {
				domList = append(domList, "domain:"+strings.TrimPrefix(d, "."))
			} else {
				domList = append(domList, "domain:"+d)
			}
		}
		iranCidrsAny := make([]any, 0, len(iranianDirectCIDRStrings))
		for _, cidr := range iranianDirectCIDRStrings {
			iranCidrsAny = append(iranCidrsAny, cidr)
		}
		prepRules := make([]any, 0, 3)
		if !hasDnsIranDirectRule {
			prepRules = append(prepRules, map[string]any{
				"type":        "field",
				"inboundTag":  []any{"dns-internal"},
				"ip":          []any{"178.22.122.100", "185.51.200.2", "10.202.10.202", "217.218.127.127", "217.218.155.155"},
				"outboundTag": "direct",
			})
		}
		prepRules = append(prepRules,
			map[string]any{
				"type":        "field",
				"domain":      domList,
				"outboundTag": "direct",
			},
			map[string]any{
				"type":        "field",
				"ip":          iranCidrsAny,
				"outboundTag": "direct",
			},
		)
		rulesList = append(prepRules, rulesList...)
	}
	if dnsPolicy.AiUnlockEnabled {
		aiDomainsAny := make([]any, 0, len(defaultAiUnlockDomains))
		for _, d := range defaultAiUnlockDomains {
			aiDomainsAny = append(aiDomainsAny, "domain:"+d)
		}
		// Ensure AI services always traverse the active VPN outbound and never bypass via split-tunnel.
		rulesList = append([]any{map[string]any{
			"type":        "field",
			"domain":      aiDomainsAny,
			"outboundTag": primaryTag,
		}}, rulesList...)
	}
	if adBlocker {
		adXrayDomains := make([]any, 0, len(adDomainsSuffixes))
		for _, dom := range adDomainsSuffixes {
			adXrayDomains = append(adXrayDomains, "domain:"+dom)
		}
		rulesList = append([]any{map[string]any{
			"type":        "field",
			"domain":      adXrayDomains,
			"outboundTag": "block",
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

type xrayCandidateSpec struct {
	Label      string
	ConfigJSON string
}

func injectXrayFragmentVariant(baseJSON, packets, length, interval string) (string, bool) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(baseJSON), &cfg); err != nil {
		return "", false
	}
	outbounds, ok := cfg["outbounds"].([]any)
	if !ok || len(outbounds) == 0 {
		return "", false
	}

	modified := false
	hasFragmentTag := false
	for _, obRaw := range outbounds {
		if m, ok := obRaw.(map[string]any); ok {
			if tag, _ := m["tag"].(string); tag == "fragment" {
				hasFragmentTag = true
			}
		}
	}

	for _, obRaw := range outbounds {
		ob, ok := obRaw.(map[string]any)
		if !ok {
			continue
		}
		proto, _ := ob["protocol"].(string)
		if proto == "freedom" || proto == "blackhole" || proto == "dns" || proto == "wireguard" {
			continue
		}
		stream, _ := ob["streamSettings"].(map[string]any)
		if stream == nil {
			continue
		}
		sec, _ := stream["security"].(string)
		if !strings.EqualFold(sec, "tls") {
			continue
		}
		sockopt, _ := stream["sockopt"].(map[string]any)
		if sockopt == nil {
			sockopt = map[string]any{}
		}
		sockopt["dialerProxy"] = "fragment"
		sockopt["tcpNoDelay"] = true
		stream["sockopt"] = sockopt
		modified = true
		break
	}

	if !modified {
		return "", false
	}

	fragOutbound := map[string]any{
		"tag":      "fragment",
		"protocol": "freedom",
		"settings": map[string]any{
			"fragment": map[string]any{
				"packets":  packets,
				"length":   length,
				"interval": interval,
			},
		},
		"streamSettings": map[string]any{
			"sockopt": map[string]any{
				"tcpNoDelay": true,
			},
		},
	}

	if hasFragmentTag {
		for idx, obRaw := range outbounds {
			if m, ok := obRaw.(map[string]any); ok {
				if tag, _ := m["tag"].(string); tag == "fragment" {
					outbounds[idx] = fragOutbound
					break
				}
			}
		}
	} else {
		newOut := make([]any, 0, len(outbounds)+1)
		newOut = append(newOut, outbounds[0], fragOutbound)
		newOut = append(newOut, outbounds[1:]...)
		outbounds = newOut
	}
	cfg["outbounds"] = outbounds

	b, err := json.Marshal(cfg)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// buildXrayAdaptiveCandidateConfigs generates primary + anti-DPI fragment fallbacks when regime == "auto".
func buildXrayAdaptiveCandidateConfigs(rawJSON string, regime string, overridePort int) []xrayCandidateSpec {
	return buildXrayAdaptiveCandidateConfigsWithOptions(rawJSON, regime, overridePort, false, false)
}

func buildXrayAdaptiveCandidateConfigsWithOptions(rawJSON string, regime string, overridePort int, adBlocker bool, domesticSplit bool) []xrayCandidateSpec {
	return buildXrayAdaptiveCandidateConfigsWithDnsOptions(rawJSON, regime, overridePort, adBlocker, domesticSplit, xrayDnsPolicy{})
}

func buildXrayAdaptiveCandidateConfigsWithDnsOptions(rawJSON string, regime string, overridePort int, adBlocker bool, domesticSplit bool, dnsPolicy xrayDnsPolicy) []xrayCandidateSpec {
	basePrepared := prepareXrayConfigForEngineWithDnsOptions(rawJSON, "127.0.0.1", overridePort, "", "", "", 0, adBlocker, domesticSplit, dnsPolicy)
	candidates := []xrayCandidateSpec{
		{Label: "مستقیم", ConfigJSON: basePrepared},
	}
	if !strings.EqualFold(strings.TrimSpace(regime), "auto") {
		return candidates
	}
	if fragTls, ok := injectXrayFragmentVariant(basePrepared, "tlshello", "20-40", "5-15"); ok {
		candidates = append(candidates, xrayCandidateSpec{
			Label:      "ضد-DPI (تقطیع tlshello)",
			ConfigJSON: fragTls,
		})
	}
	if fragDeep, ok := injectXrayFragmentVariant(basePrepared, "1-3", "8-18", "5-15"); ok {
		candidates = append(candidates, xrayCandidateSpec{
			Label:      "ضد-DPI شدید (تقطیع 1-3)",
			ConfigJSON: fragDeep,
		})
	}
	return candidates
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

func selectOptimalPsiphonRegime(fastlyTlsOk bool, fastlyRttMs int64, akamaiTlsOk bool, akamaiRttMs int64, dohOk bool) string {
	bestRtt := int64(99999)
	if fastlyTlsOk && fastlyRttMs < bestRtt {
		bestRtt = fastlyRttMs
	}
	if akamaiTlsOk && akamaiRttMs < bestRtt {
		bestRtt = akamaiRttMs
	}
	if fastlyTlsOk && akamaiTlsOk {
		if bestRtt <= 320 {
			return "hyper"
		}
		if bestRtt <= 650 {
			return "normal"
		}
		return "severe"
	}
	if fastlyTlsOk || akamaiTlsOk {
		if bestRtt <= 380 {
			return "hyper"
		}
		return "severe"
	}
	if dohOk {
		return "severe"
	}
	return "blackout"
}

func (e *Engine) resolveAutoPsiphonRegime() string {
	type probeRes struct {
		ok  bool
		rtt int64
	}
	probeTLS := func(ipPort, sni string) probeRes {
		start := time.Now()
		d := &net.Dialer{Timeout: 1700 * time.Millisecond}
		ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Millisecond)
		defer cancel()
		raw, err := d.DialContext(ctx, "tcp4", ipPort)
		if err != nil {
			return probeRes{}
		}
		defer raw.Close()
		tc := tls.Client(raw, &tls.Config{
			ServerName:         sni,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			return probeRes{}
		}
		rtt := time.Since(start).Milliseconds()
		if rtt < 1 {
			rtt = 1
		}
		return probeRes{ok: true, rtt: rtt}
	}

	var wg sync.WaitGroup
	var fastlyRes, akamaiRes probeRes
	var dohOk atomic.Bool

	wg.Add(3)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		fastlyRes = probeTLS("151.101.2.132:443", "pypi.org")
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		akamaiRes = probeTLS("23.215.0.206:443", "digikala.com")
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		c, err := net.DialTimeout("tcp4", "1.1.1.1:443", 1400*time.Millisecond)
		if err == nil {
			_ = c.Close()
			dohOk.Store(true)
		}
	}()
	wg.Wait()

	return selectOptimalPsiphonRegime(fastlyRes.ok, fastlyRes.rtt, akamaiRes.ok, akamaiRes.rtt, dohOk.Load())
}

// mapPsiphonRegimeToAether maps Psiphon regime names cleanly to valid Aether regimes without modifying aether_engine.go.
func mapPsiphonRegimeToAether(regime string, warpDeepScan bool) string {
	r := strings.ToLower(strings.TrimSpace(regime))
	switch r {
	case "normal", "severe", "blackout":
		return r
	default:
		if warpDeepScan {
			return "severe"
		}
		return "auto"
	}
}

// startAetherUpstreamForPsiphon launches a completely isolated child Aether Engine on 127.0.0.1:0
// using existing Aether MASQUE/WireGuard transport logic untouched, returning its ready SOCKS5 AddrPort.
func (e *Engine) startAetherUpstreamForPsiphon(deadline time.Time) (netip.AddrPort, *Engine, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return netip.AddrPort{}, nil, fmt.Errorf("aether local listener failed: %w", err)
	}
	ap, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return netip.AddrPort{}, nil, err
	}

	childTimeout := int(time.Until(deadline).Seconds())
	if childTimeout < 20 {
		childTimeout = 20
	}
	if childTimeout > 180 {
		childTimeout = 180
	}

	bypassOff := false
	childProf := e.profile
	childProf.Mode = "aether"
	childProf.Regime = mapPsiphonRegimeToAether(e.profile.Regime, e.profile.WarpDeepScan)
	childProf.LocalSocksAddr = ap.String()
	childProf.DomesticSuffixes = nil
	childProf.BypassIran = &bypassOff
	childProf.KillSwitch = false
	childProf.AdBlocker = false
	if childProf.WarpJunkCount < 0 || childProf.WarpJunkCount > 12 {
		childProf.WarpJunkCount = 4
	}

	child := &Engine{
		profile:            childProf,
		timeoutSec:         childTimeout,
		aead:               e.aead,
		httpClient:         e.httpClient,
		listener:           ln,
		isChildUpstream:    true,
		stopCh:             make(chan struct{}),
		mciDialTracker:     newMciDialGuard(),
		psiphonDialTracker: newMciDialGuard(),
		mciStallSig:        make(chan struct{}, 8),
	}
	child.tunFd.Store(-1)
	child.activeWarpEP.Store("")
	child.activeCountry.Store("")
	child.lastError.Store("")
	child.connectState.Store("connecting")
	child.activeTransport.Store("در حال آماده‌سازی هسته Aether...")
	child.running.Store(true)

	e.mu.Lock()
	if !e.running.Load() {
		e.mu.Unlock()
		child.Stop()
		return netip.AddrPort{}, nil, errors.New("parent engine stopped")
	}
	oldUpstream := e.aetherUpstream
	e.aetherUpstream = child
	e.mu.Unlock()
	if oldUpstream != nil {
		oldUpstream.Stop()
	}

	stageLabel := "Aether ← Psiphon"
	if isTorMode(e.profile.Mode) {
		stageLabel = "Aether ← Tor"
	}
	e.activeTransport.Store("مرحله ۱/۲ (" + stageLabel + "): در حال اتصال اولیه به هسته Aether...")
	go child.serveSocksLoopOn(ln, false)
	go child.startWarpSession()

	for e.running.Load() && time.Now().Before(deadline) {
		cState, _ := child.connectState.Load().(string)
		if cState == "connected" && child.warpReady.Load() && (child.getActiveMciWgNet() != nil || child.getWgNet() != nil) {
			return ap, child, nil
		}
		if cState == "failed" {
			errTxt, _ := child.lastError.Load().(string)
			if errTxt == "" {
				errTxt = "Aether نتوانست به کلودفلر متصل شود"
			}
			e.mu.Lock()
			if e.aetherUpstream == child {
				e.aetherUpstream = nil
			}
			e.mu.Unlock()
			child.Stop()
			return netip.AddrPort{}, nil, errors.New(errTxt)
		}
		if tr, _ := child.activeTransport.Load().(string); strings.TrimSpace(tr) != "" {
			e.activeTransport.Store("مرحله ۱/۲ (" + stageLabel + "): " + tr)
		}
		select {
		case <-e.stopCh:
			e.mu.Lock()
			if e.aetherUpstream == child {
				e.aetherUpstream = nil
			}
			e.mu.Unlock()
			child.Stop()
			return netip.AddrPort{}, nil, errors.New("اتصال توسط کاربر لغو شد")
		case <-time.After(220 * time.Millisecond):
		}
	}

	e.mu.Lock()
	if e.aetherUpstream == child {
		e.aetherUpstream = nil
	}
	e.mu.Unlock()
	child.Stop()
	return netip.AddrPort{}, nil, fmt.Errorf("تایم‌اوت مرحله اول Aether پس از %d ثانیه", childTimeout)
}

func normalizeHttpProxyHostInput(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	s = strings.TrimSuffix(s, "/")
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		s = h
	}
	return strings.Trim(s, "[]")
}

func resolvePsiphonHttpProxyConfig(prof ClientProfile) (enabled bool, upstreamURL string, hostPort string, errMsg string) {
	if !prof.PsiphonProxyEnabled {
		return false, "", "", ""
	}
	mode := strings.ToLower(strings.TrimSpace(prof.PsiphonProxyMode))
	if mode == "" {
		if strings.TrimSpace(prof.PsiphonProxyHost) != "" {
			mode = "custom"
		} else {
			mode = "system"
		}
	}
	if mode == "system" {
		host := normalizeHttpProxyHostInput(prof.PsiphonProxyHost)
		port := prof.PsiphonProxyPort
		if host != "" && port >= 1 && port <= 65535 {
			hp := net.JoinHostPort(host, strconv.Itoa(port))
			u := &url.URL{Scheme: "http", Host: hp}
			return true, u.String(), hp, ""
		}
		for _, envKey := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			envVal := strings.TrimSpace(os.Getenv(envKey))
			if envVal == "" {
				continue
			}
			candidate := envVal
			if !strings.Contains(candidate, "://") {
				candidate = "http://" + candidate
			}
			u, err := url.Parse(candidate)
			if err != nil {
				continue
			}
			h := strings.TrimSpace(u.Hostname())
			pStr := strings.TrimSpace(u.Port())
			if h == "" {
				continue
			}
			if pStr == "" {
				pStr = "8080"
			}
			pNum, pErr := strconv.Atoi(pStr)
			if pErr != nil || pNum < 1 || pNum > 65535 {
				continue
			}
			u.Scheme = "http"
			hp := net.JoinHostPort(h, strconv.Itoa(pNum))
			u.Host = hp
			return true, u.String(), hp, ""
		}
		return true, "", "", "پروکسی شبکه سیستم در دستگاه تنظیم نشده یا شناسایی نشد؛ لطفاً در بخش تنظیمات پروکسی گزینه «استفاده از تنظیمات زیر» را انتخاب و هاست/پورت را وارد کنید."
	}

	host := normalizeHttpProxyHostInput(prof.PsiphonProxyHost)
	if host == "" {
		return true, "", "", "لطفاً آدرس هاست پروکسی HTTP را وارد کنید."
	}
	port := prof.PsiphonProxyPort
	if port < 1 || port > 65535 {
		return true, "", "", "پورت پروکسی HTTP نامعتبر است (باید بین ۱ تا ۶۵۵۳۵ باشد)."
	}
	hp := net.JoinHostPort(host, strconv.Itoa(port))
	u := &url.URL{
		Scheme: "http",
		Host:   hp,
	}
	if prof.PsiphonProxyAuth {
		user := strings.TrimSpace(prof.PsiphonProxyUser)
		if user == "" {
			return true, "", "", "برای احراز هویت پروکسی، نام کاربری الزامی است."
		}
		domain := strings.TrimSpace(prof.PsiphonProxyDomain)
		if domain != "" && !strings.Contains(user, "\\") {
			user = domain + "\\" + user
		}
		u.User = url.UserPassword(user, prof.PsiphonProxyPass)
	}
	return true, u.String(), hp, ""
}

// startPsiphonSession connects Psiphon using direct standalone paths OR (when psiphon_via_aether is ON)
// connects to Aether first and tunnels Psiphon through the live Aether SOCKS5 leg.
func (e *Engine) startPsiphonSession() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	mode := strings.ToLower(strings.TrimSpace(e.profile.PsiphonMode))
	if mode == "" {
		mode = "auto"
	}
	proxyEnabled, customProxyURL, customProxyHostPort, proxyErr := resolvePsiphonHttpProxyConfig(e.profile)
	if proxyErr != "" {
		e.markFailed(proxyErr, "تنظیمات پروکسی HTTP نامعتبر")
		return
	}
	if proxyEnabled {
		if probeConn, dErr := net.DialTimeout("tcp", customProxyHostPort, 2200*time.Millisecond); dErr != nil {
			e.markFailed(
				fmt.Sprintf("اتصال به پروکسی HTTP (%s) ناموفق بود؛ از فعال بودن پروکسی اطمینان حاصل کنید. (%v)", customProxyHostPort, dErr),
				"خطای پروکسی HTTP",
			)
			return
		} else {
			_ = probeConn.Close()
		}
	}

	viaAether := !proxyEnabled && e.profile.isPsiphonViaAether()
	if viaAether {
		if strings.EqualFold(e.profile.Regime, "auto") || strings.EqualFold(e.profile.Regime, "standard") {
			e.profile.Regime = "hyper"
		}
	} else {
		if strings.EqualFold(e.profile.Regime, "auto") {
			e.activeTransport.Store("Psiphon (Auto): سنجش پینگ Fastly/Akamai و انتخاب سریع‌ترین حالت شبکه...")
			resolved := e.resolveAutoPsiphonRegime()
			e.profile.Regime = resolved
		} else if strings.EqualFold(e.profile.Regime, "standard") {
			e.profile.Regime = "hyper"
		}
	}
	directProto := strings.ToLower(strings.TrimSpace(e.profile.PsiphonDirectProto))
	if directProto == "" {
		directProto = "auto"
	}
	cdnProvider := strings.ToLower(strings.TrimSpace(e.profile.PsiphonCdnProvider))
	if cdnProvider == "" {
		cdnProvider = "auto"
	}
	cdnHost := strings.TrimSpace(e.profile.PsiphonCdnHost)
	if cdnHost == "" {
		cdnHost = strings.TrimSpace(e.profile.Sni)
	}
	if cdnHost == "" {
		cdnHost = psiphonDefaultSniForProvider(cdnProvider)
	}

	var viaAetherAddr netip.AddrPort
	if viaAether {
		ap, _, aErr := e.startAetherUpstreamForPsiphon(deadline)
		if aErr != nil {
			if e.running.Load() {
				e.markFailed(
					"اتصال مرحله اول (Aether) برقرار نشد: "+aErr.Error()+" (می‌توانید در بخش کانفیگ Psiphon گزینه Aether to Psiphon را خاموش کنید)",
					"خطای مرحله اول Aether",
				)
			}
			return
		}
		viaAetherAddr = ap
		e.activeTransport.Store("مرحله ۲/۲: Aether متصل شد · در حال اتصال Psiphon از طریق Aether...")
	} else if proxyEnabled {
		e.activeTransport.Store(fmt.Sprintf("Psiphon (HTTP Proxy %s): اتصال از طریق پروکسی HTTP...", customProxyHostPort))
	} else {
		e.activeTransport.Store(fmt.Sprintf("Psiphon (%s/%s/%s): آماده‌سازی هسته ضد فیلتر...", mode, e.profile.Regime, cdnProvider))
	}

	// Path 1: Built-in Free Psiphon Engine (or chained Aether <- Psiphon / explicit HTTP Proxy)
	var label string
	switch mode {
	case "cdn-fronting":
		label = "CDN-Fronting"
		if !viaAether && !proxyEnabled {
			e.activeTransport.Store(fmt.Sprintf("Psiphon CDN Fronting (%s): اسکن IPهای تمیز CloudFront/Fastly/CF...", cdnProvider))
		}
	case "conduit":
		label = "Conduit"
		if !viaAether && !proxyEnabled {
			e.activeTransport.Store("Psiphon Conduit: تست رله اشتراکی + چندمسیره...")
		}
	case "turbo-steady":
		label = "Turbo-Steady"
		if !viaAether && !proxyEnabled {
			e.activeTransport.Store(fmt.Sprintf("Psiphon توربو ضدافت (%s): راه‌اندازی ۴ تونل همزمان + چرخش لبه ضدتراتل...", strings.ToUpper(directProto)))
		}
	case "direct":
		label = "Direct"
		if !viaAether && !proxyEnabled {
			e.activeTransport.Store(fmt.Sprintf("Psiphon مستقیم (%s · بدون CDN): آماده‌سازی اتصال مستقیم...", strings.ToUpper(directProto)))
		}
	default:
		label = "Auto"
	}

	userEdges := parsePsiphonEdgeIPs(e.profile.PsiphonCdnEdgeIps)
	e.establishPsiphonFreeBackboneWithProxy(deadline, label, mode, directProto, cdnProvider, cdnHost, userEdges, viaAether, viaAetherAddr, customProxyURL, customProxyHostPort)
}

func (e *Engine) dialPsiphonSSH(endpoint, user, pass, directProto, cdnHost string) (*ssh.Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	dialNet := "tcp4"
	dialTarget := endpoint
	if h, p, splitErr := net.SplitHostPort(endpoint); splitErr == nil {
		if ip := net.ParseIP(h); ip != nil {
			if ip.To4() == nil {
				dialNet = "tcp6"
			}
		} else if resolved := resolveMciCleanIPv4(h); resolved != "" {
			dialTarget = net.JoinHostPort(resolved, p)
		} else {
			dialNet = "tcp"
		}
	}

	d := &net.Dialer{Timeout: 9 * time.Second}
	raw, err := d.DialContext(ctx, dialNet, dialTarget)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}

	fMin, fMax, maxW, lim := sanitizePsiphonFragParams(e.profile.Regime, 0)
	var transport net.Conn = &mciFragmentingConn{
		Conn:           raw,
		fragMin:        fMin,
		fragMax:        fMax,
		maxFragWrites:  maxW,
		fragLimitBytes: lim,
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

func psiphonDefaultSniForProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "fastly-pypi", "fastly-http":
		return "pypi.org"
	case "fastly":
		return "global.fastly.net"
	case "akamai":
		return "digikala.com"
	case "cloudfront":
		return "d1.cloudfront.net"
	case "azure":
		return "ajax.aspnetcdn.com"
	case "google":
		return "fonts.googleapis.com"
	case "cloudflare":
		return "cloudflare-dns.com"
	case "gcore":
		return "gcore.com"
	case "bunny":
		return "bunny.net"
	case "cdn77":
		return "cdn77.com"
	case "edgio", "edgecast":
		return "edgecastcdn.net"
	case "arvan":
		return "arvancloud.ir"
	default:
		return "pypi.org"
	}
}

func classifyPsiphonCdnProvider(host, preferredProvider string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h != "" {
		switch {
		case strings.Contains(h, "s3.amazonaws.com") || strings.Contains(h, "github.com") || strings.Contains(h, "raw.githubusercontent.com"):
			return "direct"
		case strings.Contains(h, "cloudfront.net"):
			return "cloudfront"
		case strings.Contains(h, "fastly.net") || strings.Contains(h, "fastlylb.net") || strings.Contains(h, "fastly") || h == "pypi.org" || h == "www.python.org":
			return "fastly"
		case strings.Contains(h, "akamai") || strings.Contains(h, "edgesuite") || h == "digikala.com" || h == "aparat.com":
			return "akamai"
		case strings.Contains(h, "azureedge.net") || strings.Contains(h, "msecnd.net") || strings.Contains(h, "aspnetcdn.com") || strings.Contains(h, "trafficmanager.net"):
			return "azure"
		case strings.Contains(h, "googleapis.com") || strings.Contains(h, "appspot.com") || strings.Contains(h, "gstatic.com") || strings.Contains(h, "googleusercontent.com") || strings.Contains(h, "ggpht.com"):
			return "google"
		case strings.Contains(h, "cloudflare") || strings.Contains(h, "workers.dev") || strings.Contains(h, "pages.dev"):
			return "cloudflare"
		case strings.Contains(h, "gcore"):
			return "gcore"
		case strings.Contains(h, "bunny"):
			return "bunny"
		case strings.Contains(h, "cdn77"):
			return "cdn77"
		case strings.Contains(h, "edgecast") || strings.Contains(h, "edgio"):
			return "edgio"
		case strings.Contains(h, "arvancloud"):
			return "arvan"
		}
	}
	pref := strings.ToLower(strings.TrimSpace(preferredProvider))
	if pref == "fastly-pypi" || pref == "fastly-http" {
		return "fastly"
	}
	if pref != "" && pref != "auto" {
		return pref
	}
	return "auto"
}

func normalizePsiphonEdgeDigits(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case r >= '۰' && r <= '۹':
			b.WriteByte(byte('0' + (r - '۰')))
		case r >= '٠' && r <= '٩':
			b.WriteByte(byte('0' + (r - '٠')))
		case r == '،' || r == '、' || r == '؛' || r == '|':
			b.WriteByte(' ')
		case r == '：':
			b.WriteByte(':')
		case r == '٫' || r == '۔' || r == '。':
			b.WriteByte('.')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func splitPsiphonEdgeTokens(raw string) []string {
	norm := normalizePsiphonEdgeDigits(raw)
	// Treat whitespace, commas, semicolons, pipes, AND runs of 2+ dots ("..", "...", ".....") as separators.
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	runes := []rune(norm)
	for i := 0; i < len(runes); {
		r := runes[i]
		if r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			flush()
			i++
			continue
		}
		if r == '.' {
			j := i
			for j < len(runes) && runes[j] == '.' {
				j++
			}
			if j-i >= 2 {
				flush()
				i = j
				continue
			}
			cur.WriteRune('.')
			i++
			continue
		}
		cur.WriteRune(r)
		i++
	}
	flush()
	return tokens
}

func isValidPsiphonPort(p string) bool {
	if p == "" {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func expandPsiphonInputCidr(cidr string, maxSamples int) []string {
	if maxSamples <= 0 {
		maxSamples = 8
	}
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil || !pfx.Addr().Is4() {
		return nil
	}
	bits := pfx.Bits()
	if bits < 0 || bits > 32 {
		return nil
	}
	if bits == 32 {
		return []string{net.JoinHostPort(pfx.Addr().String(), "443")}
	}
	hostBits := uint(32 - bits)
	size := uint64(1) << hostBits
	b := pfx.Masked().Addr().As4()
	base := binary.BigEndian.Uint32(b[:])
	if size > 4 {
		base += 1
		size -= 2
	}
	n := int(size)
	if n > maxSamples {
		n = maxSamples
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		off := uint64(i)
		if int(size) > n {
			off = (uint64(i)*2654435761 + uint64(i)*31) % size
		}
		var oct [4]byte
		binary.BigEndian.PutUint32(oct[:], base+uint32(off))
		if oct[3] == 0 {
			oct[3] = 1
		} else if oct[3] == 255 {
			oct[3] = 254
		}
		out = append(out, fmt.Sprintf("%d.%d.%d.%d:443", oct[0], oct[1], oct[2], oct[3]))
	}
	return out
}

func extractGluedPsiphonIPv4(tok string) []string {
	var found []string
	n := len(tok)
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	for i := 0; i < n; {
		if !isDigit(tok[i]) {
			i++
			continue
		}
		start := i
		octs := make([]int, 0, 4)
		pos := i
		ok := true
		for o := 0; o < 4; o++ {
			numStart := pos
			for pos < n && isDigit(tok[pos]) && pos-numStart < 3 {
				pos++
			}
			if pos == numStart {
				ok = false
				break
			}
			val, err := strconv.Atoi(tok[numStart:pos])
			if err != nil || val < 0 || val > 255 {
				ok = false
				break
			}
			octs = append(octs, val)
			if o < 3 {
				if pos >= n || tok[pos] != '.' {
					ok = false
					break
				}
				pos++
			}
		}
		if !ok || len(octs) != 4 {
			i = start + 1
			continue
		}
		ipStr := fmt.Sprintf("%d.%d.%d.%d", octs[0], octs[1], octs[2], octs[3])
		// Optional :port
		port := "443"
		if pos < n && tok[pos] == ':' {
			pStart := pos + 1
			pEnd := pStart
			for pEnd < n && isDigit(tok[pEnd]) && pEnd-pStart < 5 {
				pEnd++
			}
			if pEnd > pStart && isValidPsiphonPort(tok[pStart:pEnd]) {
				port = tok[pStart:pEnd]
				pos = pEnd
			}
		}
		// Optional /cidr
		if pos < n && tok[pos] == '/' {
			cStart := pos + 1
			cEnd := cStart
			for cEnd < n && isDigit(tok[cEnd]) && cEnd-cStart < 2 {
				cEnd++
			}
			if cEnd > cStart {
				cidr := ipStr + "/" + tok[cStart:cEnd]
				if exp := expandPsiphonInputCidr(cidr, 8); len(exp) > 0 {
					found = append(found, exp...)
					i = cEnd
					continue
				}
			}
		}
		found = append(found, net.JoinHostPort(ipStr, port))
		i = pos
	}
	return found
}

// parsePsiphonEdgeIPs accepts custom CDN fronting IPs/CIDRs/endpoints in almost any user format:
// spaces, commas, Arabic commas, semicolons, pipes, newlines, dot-runs ("..", "...", "....."),
// Persian/Arabic digits, glued IPv4 strings, [ipv6]:port, or CIDR ranges.
func parsePsiphonEdgeIPs(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := splitPsiphonEdgeTokens(raw)
	var out []string
	seen := make(map[string]bool)
	addNorm := func(norm string) {
		if norm != "" && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	for _, f := range fields {
		tok := strings.TrimSpace(f)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "/") && !strings.Contains(tok, " ") {
			if exp := expandPsiphonInputCidr(tok, 8); len(exp) > 0 {
				for _, ep := range exp {
					addNorm(ep)
				}
				continue
			}
		}
		if h, p, err := net.SplitHostPort(tok); err == nil {
			if ip := net.ParseIP(h); ip != nil && isValidPsiphonPort(p) {
				addNorm(net.JoinHostPort(ip.String(), p))
			}
			continue
		}
		if ip := net.ParseIP(tok); ip != nil {
			addNorm(net.JoinHostPort(ip.String(), "443"))
			continue
		}
		for _, glued := range extractGluedPsiphonIPv4(tok) {
			addNorm(glued)
		}
	}
	return out
}

func samplePsiphonCidrEdges(cidrs []string, port string, total int, seed uint64) []string {
	if len(cidrs) == 0 || total <= 0 {
		return nil
	}
	if port == "" {
		port = "443"
	}
	type parsedNet struct {
		base uint32
		size uint64
	}
	nets := make([]parsedNet, 0, len(cidrs))
	for _, raw := range cidrs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !pfx.Addr().Is4() {
			continue
		}
		bits := pfx.Bits()
		if bits > 30 {
			bits = 30
		}
		size := uint64(1) << uint(32-bits)
		b := pfx.Masked().Addr().As4()
		base := binary.BigEndian.Uint32(b[:])
		if size > 4 {
			base += 1
			size -= 2
		}
		nets = append(nets, parsedNet{base: base, size: size})
	}
	if len(nets) == 0 {
		return nil
	}
	out := make([]string, 0, total)
	seen := make(map[string]bool, total)
	for i := 0; i < total; i++ {
		ni := (i + int(seed%uint64(len(nets)))) % len(nets)
		pn := nets[ni]
		h := (uint64(i)*2654435761 + seed*11400714819323198485 + uint64(ni)*40503) % pn.size
		var oct [4]byte
		binary.BigEndian.PutUint32(oct[:], pn.base+uint32(h))
		if oct[3] == 0 {
			oct[3] = 1
		} else if oct[3] == 255 {
			oct[3] = 254
		}
		ip := net.IPv4(oct[0], oct[1], oct[2], oct[3])
		if isPsiphonSinkholeIP(ip) {
			continue
		}
		ep := net.JoinHostPort(ip.String(), port)
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	return out
}

func poolForPsiphonProvider(provider string) []string {
	return poolForPsiphonProviderWithMode(provider, false)
}

func poolForPsiphonProviderWithMode(provider string, deepScan bool) []string {
	seed := uint64(time.Now().Unix() / 60)
	sampleN := 24
	if deepScan {
		sampleN = 120
	}
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "fastly-pypi", "fastly":
		out := append([]string(nil), psiphonFastlyIps...)
		if deepScan {
			out = append(out, psiphonDeepFastlyIps...)
		}
		out = append(out, samplePsiphonCidrEdges(psiphonFastlyCidrs, "443", sampleN, seed)...)
		return out
	case "fastly-http":
		out := append([]string(nil), psiphonFastlyHttpIps...)
		if deepScan {
			out = append(out, psiphonDeepFastlyHttpIps...)
		}
		out = append(out, samplePsiphonCidrEdges(psiphonFastlyCidrs, "80", sampleN, seed+3)...)
		return out
	case "akamai":
		out := append([]string(nil), psiphonAkamaiIps...)
		if deepScan {
			out = append(out, psiphonDeepAkamaiIps...)
		}
		out = append(out, samplePsiphonCidrEdges(psiphonAkamaiCidrs, "443", sampleN, seed+5)...)
		return out
	case "cloudfront":
		out := append([]string(nil), psiphonCloudFrontIps...)
		if deepScan {
			out = append(out, psiphonDeepCloudFrontIps...)
		}
		out = append(out, samplePsiphonCidrEdges(psiphonCloudFrontCidrs, "443", sampleN, seed+7)...)
		return out
	case "cloudflare":
		out := append([]string(nil), psiphonCloudflareCdnIps...)
		if deepScan {
			out = append(out, psiphonDeepCloudflareIps...)
		}
		out = append(out, samplePsiphonCidrEdges(psiphonCloudflareCidrs, "443", sampleN, seed+11)...)
		return out
	case "azure":
		out := append([]string(nil), psiphonAzureCdnIps...)
		out = append(out, samplePsiphonCidrEdges(psiphonAzureCidrs, "443", sampleN/2, seed+13)...)
		return out
	case "google":
		out := append([]string(nil), psiphonGoogleCdnIps...)
		out = append(out, samplePsiphonCidrEdges(psiphonGoogleCidrs, "443", sampleN/2, seed+17)...)
		return out
	case "gcore":
		out := append([]string(nil), psiphonGcoreCdnIps...)
		out = append(out, samplePsiphonCidrEdges(psiphonGcoreCidrs, "443", sampleN/2, seed+19)...)
		return out
	case "bunny":
		out := append([]string(nil), psiphonBunnyCdnIps...)
		out = append(out, samplePsiphonCidrEdges(psiphonBunnyCidrs, "443", sampleN/2, seed+23)...)
		return out
	case "cdn77":
		out := append([]string(nil), psiphonCdn77Ips...)
		out = append(out, samplePsiphonCidrEdges(psiphonCdn77Cidrs, "443", sampleN/2, seed+29)...)
		return out
	case "edgio", "edgecast":
		out := append([]string(nil), psiphonEdgioCdnIps...)
		out = append(out, samplePsiphonCidrEdges(psiphonEdgioCidrs, "443", sampleN/2, seed+31)...)
		return out
	case "arvan":
		out := append([]string(nil), psiphonArvanCdnIps...)
		out = append(out, samplePsiphonCidrEdges(psiphonArvanCidrs, "443", sampleN/2, seed+37)...)
		return out
	default:
		out := make([]string, 0, 256)
		if deepScan {
			out = append(out, psiphonFastlyIps...)
			out = append(out, psiphonDeepFastlyIps...)
			out = append(out, samplePsiphonCidrEdges(psiphonFastlyCidrs, "443", 64, seed)...)
			out = append(out, psiphonAkamaiIps...)
			out = append(out, psiphonDeepAkamaiIps...)
			out = append(out, samplePsiphonCidrEdges(psiphonAkamaiCidrs, "443", 48, seed+5)...)
			out = append(out, psiphonFastlyHttpIps...)
			out = append(out, psiphonDeepFastlyHttpIps...)
			out = append(out, samplePsiphonCidrEdges(psiphonFastlyCidrs, "80", 32, seed+3)...)
			out = append(out, psiphonCloudFrontIps...)
			out = append(out, psiphonDeepCloudFrontIps...)
			out = append(out, samplePsiphonCidrEdges(psiphonCloudFrontCidrs, "443", 48, seed+7)...)
			out = append(out, psiphonCloudflareCdnIps...)
			out = append(out, psiphonDeepCloudflareIps...)
			out = append(out, samplePsiphonCidrEdges(psiphonCloudflareCidrs, "443", 48, seed+11)...)
			out = append(out, psiphonAzureCdnIps...)
			out = append(out, psiphonGoogleCdnIps...)
			out = append(out, psiphonGcoreCdnIps...)
			out = append(out, psiphonBunnyCdnIps...)
			out = append(out, psiphonCdn77Ips...)
			out = append(out, psiphonEdgioCdnIps...)
			out = append(out, psiphonArvanCdnIps...)
		} else {
			out = append(out, psiphonFastlyIps[:12]...)
			out = append(out, psiphonAkamaiIps[:8]...)
			out = append(out, psiphonFastlyHttpIps[:6]...)
			out = append(out, psiphonCloudFrontIps[:8]...)
			out = append(out, psiphonCloudflareCdnIps[:8]...)
			out = append(out, psiphonAzureCdnIps[:4]...)
			out = append(out, psiphonGoogleCdnIps[:4]...)
			out = append(out, psiphonGcoreCdnIps[:2]...)
			out = append(out, psiphonEdgioCdnIps[:2]...)
		}
		return out
	}
}

// isPsiphonSinkholeIP catches Iran ISP DNS sinkholes (10.10.34.x) as well as spoofed loopback/private/CG-NAT/multicast IPs.
func isPsiphonSinkholeIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// RFC 6598 CG-NAT 100.64.0.0/10 frequently used as ISP transparent block-page / sinkhole
	if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return isIranSinkholeIP(ip4)
}

func skipDNSName(pkt []byte, p int) (int, bool) {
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
		if l&0xc0 != 0 || p+1+l >= len(pkt) {
			return 0, false
		}
		p += 1 + l
	}
	return 0, false
}

func extractAllARecords(dnsPacket []byte) []string {
	if len(dnsPacket) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(dnsPacket[4:6]))
	anCount := int(binary.BigEndian.Uint16(dnsPacket[6:8]))
	off := 12
	for q := 0; q < qdCount && off < len(dnsPacket); q++ {
		next, ok := skipDNSName(dnsPacket, off)
		if !ok || next+4 > len(dnsPacket) {
			return nil
		}
		off = next + 4
	}
	var ips []string
	seen := make(map[string]bool)
	for a := 0; a < anCount && off < len(dnsPacket); a++ {
		next, ok := skipDNSName(dnsPacket, off)
		if !ok || next+10 > len(dnsPacket) {
			break
		}
		rType := binary.BigEndian.Uint16(dnsPacket[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(dnsPacket[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(dnsPacket) {
			break
		}
		if rType == 1 && rdLen == 4 {
			ip := net.IP(dnsPacket[rdataOff : rdataOff+4])
			if !isPsiphonSinkholeIP(ip) {
				s := ip.String()
				if !seen[s] {
					seen[s] = true
					ips = append(ips, s)
				}
			}
		}
		off = rdataOff + rdLen
	}
	return ips
}

type psiphonMultiDnsCacheEntry struct {
	ips       []string
	expiresAt time.Time
}

var (
	psiphonDnsCacheMu sync.Mutex
	psiphonDnsCache   = make(map[string]psiphonMultiDnsCacheEntry)
)

// resolvePsiphonCleanIPs resolves via Multi-Provider TLS-Fragmented DoH FIRST in filtered regimes so poisoned ISP DNS is bypassed.
func resolvePsiphonCleanIPs(host string, regime string) []string {
	clean := strings.TrimSpace(host)
	if clean == "" {
		return nil
	}
	if ip := net.ParseIP(clean); ip != nil {
		if isPsiphonSinkholeIP(ip) {
			return nil
		}
		return []string{ip.String()}
	}

	psiphonDnsCacheMu.Lock()
	if ent, ok := psiphonDnsCache[clean]; ok && time.Now().Before(ent.expiresAt) && len(ent.ips) > 0 {
		res := append([]string(nil), ent.ips...)
		psiphonDnsCacheMu.Unlock()
		return res
	}
	psiphonDnsCacheMu.Unlock()

	if regime != "standard" {
		if q := buildDNSQueryPacket(clean, 1); q != nil {
			if resp := resolvePsiphonViaMultiDoH(q); len(resp) > 0 {
				if ips := extractAllARecords(resp); len(ips) > 0 {
					psiphonDnsCacheMu.Lock()
					psiphonDnsCache[clean] = psiphonMultiDnsCacheEntry{ips: ips, expiresAt: time.Now().Add(4 * time.Minute)}
					psiphonDnsCacheMu.Unlock()
					return append([]string(nil), ips...)
				}
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2000*time.Millisecond)
	defer cancel()
	if rawIPs, err := net.DefaultResolver.LookupIP(ctx, "ip4", clean); err == nil {
		var out []string
		for _, ip := range rawIPs {
			if ip4 := ip.To4(); ip4 != nil && !isPsiphonSinkholeIP(ip4) {
				out = append(out, ip4.String())
			}
		}
		if len(out) > 0 {
			psiphonDnsCacheMu.Lock()
			psiphonDnsCache[clean] = psiphonMultiDnsCacheEntry{ips: out, expiresAt: time.Now().Add(3 * time.Minute)}
			psiphonDnsCacheMu.Unlock()
			return out
		}
	}

	if q := buildDNSQueryPacket(clean, 1); q != nil {
		if resp := resolvePsiphonViaMultiDoH(q); len(resp) > 0 {
			if ips := extractAllARecords(resp); len(ips) > 0 {
				psiphonDnsCacheMu.Lock()
				psiphonDnsCache[clean] = psiphonMultiDnsCacheEntry{ips: ips, expiresAt: time.Now().Add(4 * time.Minute)}
				psiphonDnsCacheMu.Unlock()
				return append([]string(nil), ips...)
			}
		}
	}
	return nil
}

func resolvePsiphonViaMultiDoH(query []byte) []byte {
	type dohTarget struct {
		url  string
		host string
	}
	targets := []dohTarget{
		{"https://188.114.97.3/dns-query", "cloudflare-dns.com"},
		{"https://8.8.8.8/dns-query", "dns.google"},
		{"https://162.159.135.42/dns-query", "cloudflare-dns.com"},
		{"https://9.9.9.9:5053/dns-query", "dns.quad9.net"},
		{"https://8.8.4.4/dns-query", "dns.google"},
	}
	client := newFragmentedHTTPClient(9)
	for _, tgt := range targets {
		reqCtx, reqCancel := context.WithTimeout(context.Background(), 2600*time.Millisecond)
		req, err := http.NewRequestWithContext(reqCtx, "POST", tgt.url, bytes.NewReader(query))
		if err != nil {
			reqCancel()
			continue
		}
		req.Host = tgt.host
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			reqCancel()
			continue
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		reqCancel()
		if resp.StatusCode == http.StatusOK && rErr == nil && len(body) > 12 {
			return body
		}
	}
	return nil
}

// probePsiphonCdnEdge verifies real Psiphon-meek reachability:
// - For port 80 HTTP No-SNI edges: sends split HTTP request to Fastly Psiphon host
// - For port 443 TLS edges: performs TLS Record-Split handshake with fake clean SNI (e.g., pypi.org / digikala.com)
//   and checks that the CDN forwards a real HTTP response (filtering out 503/DPI resets).
func probePsiphonCdnEdge(ipPort, sni, regime string, timeout time.Duration) (int64, bool) {
	if timeout < 1200*time.Millisecond {
		timeout = 1200 * time.Millisecond
	}
	start := time.Now()
	_, portStr, _ := net.SplitHostPort(ipPort)
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp4", ipPort)
	if err != nil {
		return 0, false
	}
	defer raw.Close()
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))

	fragConn := &psiphonSmartConn{
		Conn:   raw,
		regime: regime,
	}
	if fragConn.regime == "standard" {
		fragConn.regime = "severe"
	}

	if portStr == "80" {
		probeReq := "POST / HTTP/1.1\r\nHost: nonink-sectrojan-shat.psiphon3.com\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
		if _, wErr := io.WriteString(fragConn, probeReq); wErr != nil {
			return 0, false
		}
		buf := make([]byte, 128)
		rn, _ := raw.Read(buf)
		if rn <= 0 {
			return 0, false
		}
		headStr := string(buf[:rn])
		if !strings.HasPrefix(headStr, "HTTP/") || strings.Contains(headStr, " 403 ") || strings.Contains(headStr, " 503 ") {
			return 0, false
		}
		rtt := time.Since(start).Milliseconds()
		if rtt < 1 {
			rtt = 1
		}
		return rtt, true
	}

	tlsSni := strings.TrimSpace(sni)
	if tlsSni == "" {
		tlsSni = "pypi.org"
	}
	tConn := tls.Client(fragConn, &tls.Config{
		ServerName:         tlsSni,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: true,
	})
	if err := tConn.Handshake(); err != nil {
		return 0, false
	}
	testHost := tlsSni
	if tlsSni == "pypi.org" || tlsSni == "www.python.org" || tlsSni == "global.fastly.net" {
		// Verify this Fastly PoP actually routes Psiphon meek backend (404/200 OK, not 503)
		testHost = "nonink-sectrojan-shat.psiphon3.com"
	} else if tlsSni == "digikala.com" || tlsSni == "aparat.com" || tlsSni == "www.akamai.com" {
		testHost = "engual-enity-vireacy.psiphon3.com"
	}
	_, wErr := io.WriteString(tConn, fmt.Sprintf("POST / HTTP/1.1\r\nHost: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", testHost))
	if wErr != nil {
		_ = tConn.Close()
		return 0, false
	}
	buf := make([]byte, 128)
	rn, _ := tConn.Read(buf)
	_ = tConn.Close()
	if rn <= 0 {
		return 0, false
	}
	headStr := string(buf[:rn])
	if !strings.HasPrefix(headStr, "HTTP/") || strings.Contains(headStr, " 503 ") || strings.Contains(headStr, " 403 ") {
		return 0, false
	}
	rtt := time.Since(start).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}
	return rtt, true
}

type PsiphonCdnScannedEdge struct {
	Endpoint  string `json:"endpoint"`
	Provider  string `json:"provider"`
	Sni       string `json:"sni"`
	LatencyMs int64  `json:"latency_ms"`
}

type psiphonCdnScanResponse struct {
	Ok        bool                    `json:"ok"`
	Best      string                  `json:"best"`
	Endpoints []PsiphonCdnScannedEdge `json:"endpoints"`
	Error     string                  `json:"error"`
}

func scanPsiphonCdnEdges(provider, sni, regime string, extraEdges []string, maxBudget time.Duration) []PsiphonCdnScannedEdge {
	return scanPsiphonCdnEdgesWithMode(provider, sni, regime, extraEdges, maxBudget, false)
}

func scanPsiphonCdnEdgesWithMode(provider, sni, regime string, extraEdges []string, maxBudget time.Duration, deepScan bool) []PsiphonCdnScannedEdge {
	provNorm := strings.ToLower(strings.TrimSpace(provider))
	if provNorm == "" {
		provNorm = "auto"
	}
	effSni := strings.TrimSpace(sni)
	if effSni == "" {
		effSni = psiphonDefaultSniForProvider(provNorm)
	}

	type cand struct {
		ep   string
		prov string
		sni  string
	}
	var cands []cand
	seen := make(map[string]bool)
	addCand := func(ep, p, s string) {
		if ep == "" || seen[ep] {
			return
		}
		seen[ep] = true
		cands = append(cands, cand{ep: ep, prov: p, sni: s})
	}

	for _, u := range extraEdges {
		addCand(u, classifyPsiphonCdnProvider("", provNorm), effSni)
	}
	if provNorm == "auto" {
		seed := uint64(time.Now().Unix() / 60)
		fastlyList := append([]string(nil), psiphonFastlyIps[:12]...)
		akamaiList := append([]string(nil), psiphonAkamaiIps[:8]...)
		fastlyHttpList := append([]string(nil), psiphonFastlyHttpIps[:6]...)
		cfFrontList := append([]string(nil), psiphonCloudFrontIps[:8]...)
		cfCdnList := append([]string(nil), psiphonCloudflareCdnIps[:8]...)
		if deepScan {
			fastlyList = append(append([]string(nil), psiphonFastlyIps...), psiphonDeepFastlyIps...)
			fastlyList = append(fastlyList, samplePsiphonCidrEdges(psiphonFastlyCidrs, "443", 64, seed)...)
			akamaiList = append(append([]string(nil), psiphonAkamaiIps...), psiphonDeepAkamaiIps...)
			akamaiList = append(akamaiList, samplePsiphonCidrEdges(psiphonAkamaiCidrs, "443", 48, seed+5)...)
			fastlyHttpList = append(append([]string(nil), psiphonFastlyHttpIps...), psiphonDeepFastlyHttpIps...)
			fastlyHttpList = append(fastlyHttpList, samplePsiphonCidrEdges(psiphonFastlyCidrs, "80", 32, seed+3)...)
			cfFrontList = append(append([]string(nil), psiphonCloudFrontIps...), psiphonDeepCloudFrontIps...)
			cfFrontList = append(cfFrontList, samplePsiphonCidrEdges(psiphonCloudFrontCidrs, "443", 48, seed+7)...)
			cfCdnList = append(append([]string(nil), psiphonCloudflareCdnIps...), psiphonDeepCloudflareIps...)
			cfCdnList = append(cfCdnList, samplePsiphonCidrEdges(psiphonCloudflareCidrs, "443", 48, seed+11)...)
		} else {
			fastlyList = append(fastlyList, samplePsiphonCidrEdges(psiphonFastlyCidrs, "443", 12, seed)...)
			akamaiList = append(akamaiList, samplePsiphonCidrEdges(psiphonAkamaiCidrs, "443", 8, seed+5)...)
			cfFrontList = append(cfFrontList, samplePsiphonCidrEdges(psiphonCloudFrontCidrs, "443", 8, seed+7)...)
			cfCdnList = append(cfCdnList, samplePsiphonCidrEdges(psiphonCloudflareCidrs, "443", 8, seed+11)...)
		}
		for _, ep := range fastlyList {
			addCand(ep, "fastly", "pypi.org")
		}
		for _, ep := range akamaiList {
			addCand(ep, "akamai", "digikala.com")
		}
		for _, ep := range fastlyHttpList {
			addCand(ep, "fastly", "no-sni")
		}
		for _, ep := range cfFrontList {
			addCand(ep, "cloudfront", "d1.cloudfront.net")
		}
		for _, ep := range cfCdnList {
			addCand(ep, "cloudflare", "cloudflare-dns.com")
		}
		if deepScan {
			for _, ep := range psiphonAzureCdnIps {
				addCand(ep, "azure", "ajax.aspnetcdn.com")
			}
			for _, ep := range psiphonGoogleCdnIps {
				addCand(ep, "google", "fonts.googleapis.com")
			}
			for _, ep := range psiphonGcoreCdnIps {
				addCand(ep, "gcore", "gcore.com")
			}
			for _, ep := range psiphonBunnyCdnIps {
				addCand(ep, "bunny", "bunny.net")
			}
			for _, ep := range psiphonCdn77Ips {
				addCand(ep, "cdn77", "cdn77.com")
			}
			for _, ep := range psiphonEdgioCdnIps {
				addCand(ep, "edgio", "edgecastcdn.net")
			}
			for _, ep := range psiphonArvanCdnIps {
				addCand(ep, "arvan", "arvancloud.ir")
			}
		}
	} else {
		pKey := classifyPsiphonCdnProvider("", provNorm)
		for _, ep := range poolForPsiphonProviderWithMode(provNorm, deepScan) {
			addCand(ep, pKey, effSni)
		}
	}

	if len(cands) == 0 {
		return nil
	}
	if maxBudget < 1500*time.Millisecond {
		maxBudget = 3200 * time.Millisecond
	}

	workers := 12
	if deepScan {
		workers = 20
	}

	var mu sync.Mutex
	var results []PsiphonCdnScannedEdge
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	stopDeadline := time.Now().Add(maxBudget)

	for _, c := range cands {
		if time.Now().After(stopDeadline) {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(item cand) {
			defer func() { _ = recover() }()
			defer wg.Done()
			defer func() { <-sem }()
			rem := time.Until(stopDeadline)
			if rem < 900*time.Millisecond {
				rem = 900 * time.Millisecond
			}
			if rem > 2600*time.Millisecond {
				rem = 2600 * time.Millisecond
			}
			if rtt, ok := probePsiphonCdnEdge(item.ep, item.sni, regime, rem); ok {
				mu.Lock()
				results = append(results, PsiphonCdnScannedEdge{
					Endpoint:  item.ep,
					Provider:  item.prov,
					Sni:       item.sni,
					LatencyMs: rtt,
				})
				mu.Unlock()
			}
		}(c)
	}
	wg.Wait()

	for i := 1; i < len(results); i++ {
		cur := results[i]
		j := i - 1
		for j >= 0 && results[j].LatencyMs > cur.LatencyMs {
			results[j+1] = results[j]
			j--
		}
		results[j+1] = cur
	}
	return results
}

// ScanPsiphonCdnJSON scans clean multi-CDN edge IPs (Fastly pypi.org/HTTP, Akamai, CloudFront, Cloudflare, Azure, Google, Gcore, Bunny, CDN77, Edgio, Arvan).
func ScanPsiphonCdnJSON(provider, sni string) string {
	return ScanPsiphonCdnDeepJSON(provider, sni, false)
}

// ScanPsiphonCdnDeepJSON runs standard or expanded Deep Scan over multi-CDN edge IPs and official CIDRs for Psiphon.
func ScanPsiphonCdnDeepJSON(provider, sni string, deepScan bool) string {
	encode := func(r psiphonCdnScanResponse) string {
		b, err := json.Marshal(r)
		if err != nil {
			return `{"ok":false,"endpoints":[],"error":"marshal error"}`
		}
		return string(b)
	}
	budget := 6500 * time.Millisecond
	if deepScan {
		budget = 14000 * time.Millisecond
	}
	results := scanPsiphonCdnEdgesWithMode(provider, sni, "severe", nil, budget, deepScan)
	if len(results) == 0 {
		return encode(psiphonCdnScanResponse{
			Ok:        false,
			Endpoints: []PsiphonCdnScannedEdge{},
			Error:     "هیچ IP تمیز CDN به تونل سایفون پاسخ نداد؛ حالت Auto (Fastly pypi.org / No SNI) را امتحان کنید.",
		})
	}
	return encode(psiphonCdnScanResponse{
		Ok:        true,
		Best:      results[0].Endpoint,
		Endpoints: results,
		Error:     "",
	})
}

func (e *Engine) verifyCdnFrontingPool(cdnHost string) string {
	edges := scanPsiphonCdnEdges("auto", cdnHost, "severe", nil, 3200*time.Millisecond)
	if len(edges) > 0 {
		return edges[0].Endpoint
	}
	return ""
}

func buildPsiphonCountryCycle(preferred string) []string {
	norm := strings.ToUpper(strings.TrimSpace(preferred))
	if norm == "AUTO" {
		norm = ""
	}
	defaults := []string{"DE", "NL", "GB", "FI", "SE", "CH", "FR", "AT", "", "US"}
	out := make([]string, 0, len(defaults)+1)
	seen := make(map[string]bool, len(defaults)+1)
	out = append(out, norm)
	seen[norm] = true
	for _, c := range defaults {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func sanitizePsiphonFragParams(regime string, attempt int) (fragMin, fragMax, maxWrites, limitBytes int) {
	if regime == "hyper" && attempt == 0 {
		return 12, 22, 1, 180
	}
	if regime == "standard" && attempt == 0 {
		return 14, 24, 1, 220
	}
	if regime == "blackout" {
		if attempt >= 2 {
			return 4, 9, 3, 280
		}
		if attempt == 1 {
			return 6, 12, 3, 260
		}
		return 8, 16, 2, 240
	}
	if attempt >= 2 {
		return 3, 7, 3, 280
	}
	if regime == "severe" || attempt == 1 {
		return 5, 11, 3, 256
	}
	return 8, 16, 2, 220
}

// splitTLSClientHelloToRecords splits a monolithic TLS 1.2/1.3 ClientHello record (0x16 0x03 ...)
// into multiple compliant RFC TLS Handshake records so DPI SNI extractors fail while CDNs reassemble cleanly.
func splitTLSClientHelloToRecords(pkt []byte, chunkMin, chunkMax int) [][]byte {
	if len(pkt) < 6 || pkt[0] != 0x16 || pkt[1] != 0x03 {
		return [][]byte{pkt}
	}
	recLen := int(pkt[3])<<8 | int(pkt[4])
	if recLen <= 0 || 5+recLen > len(pkt) {
		return [][]byte{pkt}
	}
	if chunkMin < 2 {
		chunkMin = 3
	}
	if chunkMax < chunkMin {
		chunkMax = chunkMin + 5
	}
	verMajor := pkt[1]
	verMinor := pkt[2]
	hsPayload := pkt[5 : 5+recLen]
	tail := pkt[5+recLen:]

	if len(hsPayload) <= chunkMin {
		return [][]byte{pkt}
	}

	var records [][]byte
	span := chunkMax - chunkMin + 1
	for off := 0; off < len(hsPayload); {
		step := chunkMin + (int(mciRandByte()) % span)
		if len(hsPayload)-off < step {
			step = len(hsPayload) - off
		}
		chunk := hsPayload[off : off+step]
		rec := make([]byte, 5+len(chunk))
		rec[0] = 0x16
		rec[1] = verMajor
		rec[2] = verMinor
		rec[3] = byte(len(chunk) >> 8)
		rec[4] = byte(len(chunk))
		copy(rec[5:], chunk)
		records = append(records, rec)
		off += step
	}
	if len(tail) > 0 {
		records = append(records, tail)
	}
	return records
}

// psiphonSmartConn applies RFC-compliant TLS Record Splitting for TLS handshakes, HTTP header fragmentation
// for cleartext Meek/HTTP requests, and light banner-safe splitting for binary OSSH/SSH.
type psiphonSmartConn struct {
	net.Conn
	regime     string
	attempt    int
	mu         sync.Mutex
	writesDone int
}

func (c *psiphonSmartConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.writesDone == 0 && len(p) > 6 && p[0] == 0x16 && p[1] == 0x03 {
		c.writesDone++
		if c.regime == "standard" && c.attempt == 0 {
			return c.Conn.Write(p)
		}
		fMin, fMax, _, _ := sanitizePsiphonFragParams(c.regime, c.attempt)
		records := splitTLSClientHelloToRecords(p, fMin, fMax)
		if len(records) <= 1 {
			return c.Conn.Write(p)
		}
		for i, rec := range records {
			if _, err := c.Conn.Write(rec); err != nil {
				return 0, err
			}
			if i+1 < len(records) {
				time.Sleep(250 * time.Microsecond)
			}
		}
		return len(p), nil
	}

	if c.writesDone == 0 && (bytes.HasPrefix(p, []byte("GET ")) || bytes.HasPrefix(p, []byte("POST ")) || bytes.HasPrefix(p, []byte("CONNECT ")) || bytes.HasPrefix(p, []byte("HEAD "))) {
		c.writesDone++
		if c.regime == "standard" && c.attempt == 0 {
			return c.Conn.Write(p)
		}
		fMin, fMax, _, _ := sanitizePsiphonFragParams(c.regime, c.attempt)
		span := fMax - fMin + 1
		if span < 1 {
			span = 1
		}
		limit := len(p)
		if limit > 180 {
			limit = 180
		}
		written := 0
		for off := 0; off < limit; {
			step := fMin + (int(mciRandByte()) % span)
			end := off + step
			if end > limit {
				end = limit
			}
			n, err := c.Conn.Write(p[off:end])
			written += n
			if err != nil {
				return written, err
			}
			off = end
		}
		if limit < len(p) {
			n2, err2 := c.Conn.Write(p[limit:])
			written += n2
			return written, err2
		}
		return written, nil
	}

	// Non-TLS binary SSH/OSSH banner/initial writes: preserve framing speed in standard/hyper/normal, gentle split in severe/blackout
	if c.writesDone < 2 && len(p) > 20 && c.regime != "standard" && c.regime != "hyper" {
		c.writesDone++
		fMin, fMax, _, lim := sanitizePsiphonFragParams(c.regime, c.attempt)
		if c.regime == "normal" {
			fMin, fMax, lim = 14, 24, 96
		}
		span := fMax - fMin + 1
		if span < 1 {
			span = 1
		}
		limit := len(p)
		if lim > 0 && limit > lim {
			limit = lim
		}
		written := 0
		for off := 0; off < limit; {
			step := fMin + (int(mciRandByte()) % span)
			end := off + step
			if end > limit {
				end = limit
			}
			n, err := c.Conn.Write(p[off:end])
			written += n
			if err != nil {
				return written, err
			}
			off = end
		}
		if limit < len(p) {
			n2, err2 := c.Conn.Write(p[limit:])
			written += n2
			return written, err2
		}
		return written, nil
	}
	c.writesDone++
	return c.Conn.Write(p)
}

func (c *psiphonSmartConn) CloseWrite() error {
	if wc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}
	return nil
}

func probePsiphonSocks5Ready(socksAddr string, budget time.Duration) error {
	if budget < 900*time.Millisecond {
		budget = 900 * time.Millisecond
	}
	sub := budget / 2
	if sub < 800*time.Millisecond {
		sub = budget
	}
	if err := probeSocks5Target(socksAddr, "cp.cloudflare.com", 80, "", sub); err == nil {
		return nil
	}
	if err := probeSocks5Target(socksAddr, "www.gstatic.com", 80, "", sub); err == nil {
		return nil
	}
	return probeSocks5Target(socksAddr, "1.1.1.1", 443, "cloudflare-dns.com", sub)
}

func copyFileSimple(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// clonePsiphonDbInto preserves Psiphon's learned psiphon.boltdb across stage escalations instead of cold-starting empty.
func clonePsiphonDbInto(srcDir, dstDir string) {
	if srcDir == "" || dstDir == "" || srcDir == dstDir {
		return
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return
	}
	_ = os.MkdirAll(dstDir, 0o700)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, ".lock") {
			continue
		}
		_ = copyFileSimple(filepath.Join(srcDir, name), filepath.Join(dstDir, name))
	}
}

const psiphonLastGoodFileName = "ramer_psiphon_last_good.json"

type psiphonLastGoodConfig struct {
	Mode           string `json:"mode"`
	DirectProto    string `json:"direct_proto"`
	CdnProto       string `json:"cdn_proto"`
	TunnelProtocol string `json:"tunnel_protocol"`
	CdnProvider    string `json:"cdn_provider"`
	CdnHost        string `json:"cdn_host"`
	EdgeEndpoint   string `json:"edge_endpoint"`
	ServerRegion   string `json:"server_region"`
	RouteLabel     string `json:"route_label"`
	ViaAether      bool   `json:"via_aether"`
	SavedAtUnix    int64  `json:"saved_at_unix"`
}

var psiphonLastGoodMu sync.Mutex

func savePsiphonLastGood(baseDir string, cfg psiphonLastGoodConfig) error {
	if strings.TrimSpace(baseDir) == "" {
		return errors.New("empty psiphon baseDir")
	}
	if cfg.SavedAtUnix == 0 {
		cfg.SavedAtUnix = time.Now().Unix()
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	psiphonLastGoodMu.Lock()
	defer psiphonLastGoodMu.Unlock()
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return err
	}
	target := filepath.Join(baseDir, psiphonLastGoodFileName)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func loadPsiphonLastGood(baseDir string) (psiphonLastGoodConfig, bool) {
	var cfg psiphonLastGoodConfig
	if strings.TrimSpace(baseDir) == "" {
		return cfg, false
	}
	psiphonLastGoodMu.Lock()
	defer psiphonLastGoodMu.Unlock()
	raw, err := os.ReadFile(filepath.Join(baseDir, psiphonLastGoodFileName))
	if err != nil || len(raw) == 0 {
		return cfg, false
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return psiphonLastGoodConfig{}, false
	}
	if cfg.Mode == "" && cfg.EdgeEndpoint == "" && cfg.TunnelProtocol == "" {
		return psiphonLastGoodConfig{}, false
	}
	return cfg, true
}

func updatePsiphonLastGoodRegion(baseDir, region string) {
	reg := strings.ToUpper(strings.TrimSpace(region))
	if reg == "" || strings.TrimSpace(baseDir) == "" {
		return
	}
	cfg, ok := loadPsiphonLastGood(baseDir)
	if !ok || strings.EqualFold(cfg.ServerRegion, reg) {
		return
	}
	cfg.ServerRegion = reg
	cfg.SavedAtUnix = time.Now().Unix()
	_ = savePsiphonLastGood(baseDir, cfg)
}

func clearPsiphonSessionCache(baseDir string) {
	dir := strings.TrimSpace(baseDir)
	if dir == "" {
		return
	}
	psiphonLastGoodMu.Lock()
	defer psiphonLastGoodMu.Unlock()
	_ = os.Remove(filepath.Join(dir, psiphonLastGoodFileName))
	_ = os.Remove(filepath.Join(dir, psiphonLastGoodFileName+".tmp"))
}

func isPsiphonLastGoodCompatible(mode, directProto, cdnProvider, cdnProto, cdnHost, preferredRegion string, cfg psiphonLastGoodConfig) bool {
	return isPsiphonLastGoodCompatibleWithChain(mode, directProto, cdnProvider, cdnProto, cdnHost, preferredRegion, false, cfg)
}

func isPsiphonLastGoodCompatibleWithChain(mode, directProto, cdnProvider, cdnProto, cdnHost, preferredRegion string, viaAether bool, cfg psiphonLastGoodConfig) bool {
	if cfg.ViaAether != viaAether {
		return false
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	cm := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cm == "" {
		return false
	}
	// Never lock future Auto connections into slow throttled CDN fronting; Auto should always retry fast direct routes first.
	if !viaAether && m == "auto" && (cm == "cdn-fronting" || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(cfg.TunnelProtocol)), "FRONTED-")) {
		return false
	}
	if m != "" && m != "auto" && m != cm {
		return false
	}
	dp := strings.ToLower(strings.TrimSpace(directProto))
	cdp := strings.ToLower(strings.TrimSpace(cfg.DirectProto))
	if m == "direct" && dp != "" && dp != "auto" && cdp != "" && dp != cdp {
		return false
	}
	if m == "cdn-fronting" {
		cp := strings.ToLower(strings.TrimSpace(cdnProvider))
		ccp := strings.ToLower(strings.TrimSpace(cfg.CdnProvider))
		if cp != "" && cp != "auto" && ccp != "" && cp != ccp {
			return false
		}
		cpr := strings.ToUpper(strings.TrimSpace(cdnProto))
		ccpr := strings.ToUpper(strings.TrimSpace(cfg.CdnProto))
		if cpr != "" && cpr != "AUTO" && ccpr != "" && cpr != ccpr {
			return false
		}
		ch := strings.ToLower(strings.TrimSpace(cdnHost))
		cch := strings.ToLower(strings.TrimSpace(cfg.CdnHost))
		if ch != "" && cch != "" && ch != cch {
			return false
		}
	}
	reqReg := strings.ToUpper(strings.TrimSpace(preferredRegion))
	cfgReg := strings.ToUpper(strings.TrimSpace(cfg.ServerRegion))
	if reqReg != "" && reqReg != "AUTO" && cfgReg != "" && reqReg != cfgReg {
		return false
	}
	return cfg.EdgeEndpoint != "" || cfg.TunnelProtocol != "" || cfg.RouteLabel != ""
}

func prependUniqueEdge(edge string, edges []string) []string {
	cleaned := strings.TrimSpace(edge)
	out := make([]string, 0, len(edges)+1)
	seen := map[string]bool{}
	if cleaned != "" {
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	for _, item := range edges {
		t := strings.TrimSpace(item)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func probePsiphonSavedEdgeReachable(edgeEP, sni string, timeout time.Duration) bool {
	edgeEP = strings.TrimSpace(edgeEP)
	if edgeEP == "" {
		return false
	}
	h, p, err := net.SplitHostPort(edgeEP)
	if err != nil || h == "" {
		return false
	}
	if p == "" {
		p = "443"
		edgeEP = net.JoinHostPort(h, p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", edgeEP)
	if err != nil {
		return false
	}
	if p == "443" || p == "8443" {
		srvName := strings.TrimSpace(sni)
		if srvName == "" {
			srvName = "pypi.org"
		}
		tc := tls.Client(raw, &tls.Config{
			ServerName:         srvName,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
			InsecureSkipVerify: true,
		})
		hsErr := tc.HandshakeContext(ctx)
		_ = tc.Close()
		return hsErr == nil
	}
	_ = raw.Close()
	return true
}

type psiphonActiveHandle struct {
	cancel          context.CancelFunc
	done            chan struct{}
	runErrCh        chan error
	connectedAt     time.Time
	savedConfig     psiphonLastGoodConfig
	connectedProto  string
	connectedRegion string
	edgeEndpoint    string
}

// evaluatePsiphonEarlyHealth switches ONLY on true controller exit/disconnect
// so slow/bursty mobile browsing or light streams are never torn down mid-session.
func evaluatePsiphonEarlyHealth(
	elapsed time.Duration,
	exited bool,
	activeTxDelta int64,
	rxDelta int64,
	sinceLastRx time.Duration,
	peakRxBps int64,
	currentRxBps int64,
) (bool, string) {
	_ = elapsed
	_ = activeTxDelta
	_ = rxDelta
	_ = sinceLastRx
	_ = peakRxBps
	_ = currentRxBps
	if exited {
		return true, "disconnect"
	}
	return false, ""
}

func (e *Engine) establishPsiphonFreeBackbone(
	deadline time.Time,
	modeLabel string,
	mode string,
	directProto string,
	cdnProvider string,
	cdnHost string,
	userEdges []string,
) {
	e.establishPsiphonFreeBackboneWithChain(deadline, modeLabel, mode, directProto, cdnProvider, cdnHost, userEdges, false, netip.AddrPort{})
}

func (e *Engine) establishPsiphonFreeBackboneWithChain(
	deadline time.Time,
	modeLabel string,
	mode string,
	directProto string,
	cdnProvider string,
	cdnHost string,
	userEdges []string,
	viaAether bool,
	viaAetherAddr netip.AddrPort,
) {
	e.establishPsiphonFreeBackboneWithProxy(deadline, modeLabel, mode, directProto, cdnProvider, cdnHost, userEdges, viaAether, viaAetherAddr, "", "")
}

func (e *Engine) establishPsiphonFreeBackboneWithProxy(
	deadline time.Time,
	modeLabel string,
	mode string,
	directProto string,
	cdnProvider string,
	cdnHost string,
	userEdges []string,
	viaAether bool,
	viaAetherAddr netip.AddrPort,
	customProxyURL string,
	customProxyHostPort string,
) {
	defer func() { _ = recover() }()

	// Helper to immediately abort and await any prior global psiphon-tunnel-core controller
	// so process-global BoltDB DataStore mmap & NoticeWriter never overlap or SIGSEGV on rapid retries.
	abortAndWaitGlobalPsiphon := func(maxWait time.Duration) {
		activePsiphonMu.Lock()
		prevDone := activePsiphonDone
		prevCancel := activePsiphonCancel
		prevCloseUp := activePsiphonCloseUp
		activePsiphonMu.Unlock()

		if prevCancel != nil {
			prevCancel()
		}
		if prevCloseUp != nil {
			prevCloseUp()
		}
		if prevDone != nil {
			select {
			case <-prevDone:
			case <-e.stopCh:
			case <-time.After(maxWait):
			}
		}
	}

	abortAndWaitGlobalPsiphon(8 * time.Second)

	hasHttpProxy := strings.TrimSpace(customProxyURL) != ""
	var bridge *psiphonSocksBridge
	var bridgeAddrPort netip.AddrPort
	if hasHttpProxy {
		bridgeAddrPort = netip.AddrPort{}
	} else if viaAether {
		bridgeAddrPort = viaAetherAddr
	} else {
		var bridgeLn net.Listener
		var bErr error
		bridge, bridgeLn, bridgeAddrPort, bErr = startPsiphonSocks5Bridge(e.profile.Regime, e.psiphonDialTracker, "", e.stopCh)
		if bErr != nil {
			if e.running.Load() {
				e.markFailed("خطا در آماده‌سازی پل ارتباطی Psiphon: "+bErr.Error(), "خطای Psiphon")
			}
			return
		}
		bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)

		e.mu.Lock()
		if !e.running.Load() {
			e.mu.Unlock()
			_ = bridgeLn.Close()
			bridge.closeAllConns()
			return
		}
		e.psiphonBridgeLn = bridgeLn
		e.psiphonBridgeSrv = bridge
		e.mu.Unlock()
	}

	closeBridgeConns := func() {
		if bridge != nil {
			bridge.closeAllConns()
		}
		if viaAether {
			e.mu.Lock()
			up := e.aetherUpstream
			e.mu.Unlock()
			if up != nil {
				up.closeAllClientConns()
			}
		}
	}

	// Always use one stable persistent datastore directory per app install — NEVER rm -rf while BoltDB is open!
	baseDir := strings.TrimSpace(e.profile.PsiphonDataDir)
	if baseDir == "" {
		baseDir = filepath.Join(os.TempDir(), "ramvpn-psiphon")
	}
	if mkErr := os.MkdirAll(baseDir, 0o700); mkErr != nil {
		if e.running.Load() {
			e.markFailed("عدم دسترسی به پوشه ذخیره Psiphon: "+mkErr.Error(), "خطای حافظه Psiphon")
		}
		return
	}
	// Do not persist or replay Psiphon's last-connection cache so subsequent connects never stall on stale session state
	clearPsiphonSessionCache(baseDir)

	runControllerPass := func(
		passAttempt int,
		passDeadline time.Time,
		passMode string,
		passDirectProto string,
		passCdnProto string,
		passCdnProv string,
		passCdnHost string,
		passCountry string,
		passHintProto string,
		strictHint bool,
		passBudget time.Duration,
		passDesc string,
	) (*psiphonActiveHandle, bool, string) {
		if !e.running.Load() || passBudget < 3*time.Second {
			return nil, false, ""
		}

		// Ensure no previous pass or session still owns the global BoltDB DataStore before registering this pass
		abortAndWaitGlobalPsiphon(6 * time.Second)
		if !e.running.Load() {
			return nil, false, ""
		}

		if bridge != nil {
			bridge.resetWin()
			bridge.attempt.Store(int32(passAttempt))
			bridge.strictWebPorts.Store(passMode == "cdn-fronting")
		}

		psiphonAddrPort, apErr := allocateFreeLoopbackAddrPort()
		if apErr != nil {
			return nil, false, apErr.Error()
		}
		psiphonAddrStr := psiphonAddrPort.String()

		pCtx, pCancel := context.WithCancel(context.Background())
		attemptDone := make(chan struct{})
		e.mu.Lock()
		if !e.running.Load() {
			e.mu.Unlock()
			pCancel()
			close(attemptDone)
			return nil, false, ""
		}
		e.psiphonCancel = pCancel
		e.psiphonDone = attemptDone
		e.mu.Unlock()

		activePsiphonMu.Lock()
		activePsiphonDone = attemptDone
		activePsiphonCancel = pCancel
		activePsiphonCloseUp = closeBridgeConns
		activePsiphonMu.Unlock()

		tunnelUpCh := make(chan string, 2)
		runErrCh := make(chan error, 1)
		var connectedProto atomic.Value
		connectedProto.Store("")
		var connectedRegion atomic.Value
		connectedRegion.Store("")
		var upstreamProxyErr atomic.Value
		upstreamProxyErr.Store("")

		go func(cCode string, ap netip.AddrPort) {
			defer func() {
				activePsiphonMu.Lock()
				if activePsiphonDone == attemptDone {
					activePsiphonCancel = nil
					activePsiphonCloseUp = nil
				}
				activePsiphonMu.Unlock()
				close(attemptDone)
			}()
			defer func() {
				if r := recover(); r != nil {
					select {
					case runErrCh <- fmt.Errorf("psiphon panic: %v", r):
					default:
					}
				}
			}()
			err := runDirectPsiphonControllerWithProxyOptionsEx(
				pCtx,
				bridgeAddrPort,
				baseDir,
				ap,
				cCode,
				passMode,
				passDirectProto,
				passCdnProto,
				passHintProto,
				strictHint,
				viaAether,
				customProxyURL,
				int(passBudget.Seconds()),
				e.profile.isPsiphonBeastMode(),
				e.profile.psiphonBeastWorkerCount(),
				func(evType string, data map[string]any) {
					switch evType {
					case "UpstreamProxyError":
						if msg, ok := data["message"].(string); ok && strings.TrimSpace(msg) != "" {
							upstreamProxyErr.Store(strings.TrimSpace(msg))
						} else if errS, ok := data["error"].(string); ok && strings.TrimSpace(errS) != "" {
							upstreamProxyErr.Store(strings.TrimSpace(errS))
						}
					case "ConnectingServer":
						if tp, ok := data["tunnelProtocol"].(string); ok && tp != "" {
							connectedProto.Store(tp)
						}
					case "ConnectedServerRegion":
						if reg, ok := data["serverRegion"].(string); ok && reg != "" {
							regUpper := strings.ToUpper(strings.TrimSpace(reg))
							connectedRegion.Store(regUpper)
							if len(regUpper) == 2 {
								e.activeCountry.Store(regUpper)
							}
							if e.running.Load() && e.psiphonReady.Load() {
								tp, _ := connectedProto.Load().(string)
								if tp != "" {
									if viaAether {
										e.activeTransport.Store(fmt.Sprintf("Aether ← Psiphon متصل (%s · %s)", tp, regUpper))
									} else if hasHttpProxy {
										e.activeTransport.Store(fmt.Sprintf("Psiphon (HTTP Proxy) متصل (%s · %s)", tp, regUpper))
									} else {
										e.activeTransport.Store(fmt.Sprintf("Psiphon متصل (%s · %s)", tp, regUpper))
									}
								}
							}
						}
					case "Tunnels":
						if cnt, ok := data["count"].(float64); ok && cnt > 0 {
							tp, _ := connectedProto.Load().(string)
							if tp == "" {
								tp = passDesc
							}
							select {
							case tunnelUpCh <- tp:
							default:
							}
						}
					case "EstablishTunnelTimeout":
						select {
						case runErrCh <- errors.New("establish tunnel timeout"):
						default:
						}
					}
				},
			)
			if err == nil {
				if pErrMsg, _ := upstreamProxyErr.Load().(string); pErrMsg != "" {
					err = errors.New("پروکسی HTTP: " + pErrMsg)
				}
			}
			select {
			case runErrCh <- err:
			default:
			}
		}(passCountry, psiphonAddrPort)

		e.activeTransport.Store(passDesc)

		attemptDeadline := time.Now().Add(passBudget)
		if attemptDeadline.After(passDeadline) {
			attemptDeadline = passDeadline
		}
		exitedEarly := false
		connectedViaNotice := false
		connectedProtoName := passDesc
		var errMsg string

		buildSavedConfig := func() psiphonLastGoodConfig {
			var win psiphonBridgeWinDetails
			var routeLbl string
			if bridge != nil {
				win = bridge.snapshotWin()
				routeLbl = win.RouteLabel
				if routeLbl == "" {
					routeLbl = bridge.lastRouteLabel()
				}
			} else if viaAether {
				routeLbl = "Aether ← Psiphon"
			}
			tpRaw, _ := connectedProto.Load().(string)
			if !isValidPsiphonTunnelProtocol(tpRaw) {
				if isValidPsiphonTunnelProtocol(passHintProto) {
					tpRaw = passHintProto
				} else {
					tpRaw = ""
				}
			}
			srvReg, _ := connectedRegion.Load().(string)
			if srvReg == "" {
				srvReg = strings.ToUpper(strings.TrimSpace(passCountry))
			}
			effProv := win.CdnProvider
			if effProv == "" {
				effProv = passCdnProv
			}
			effHost := win.CdnHost
			if effHost == "" {
				effHost = passCdnHost
			}
			return psiphonLastGoodConfig{
				Mode:           passMode,
				DirectProto:    passDirectProto,
				CdnProto:       passCdnProto,
				TunnelProtocol: tpRaw,
				CdnProvider:    effProv,
				CdnHost:        effHost,
				EdgeEndpoint:   win.EdgeEndpoint,
				ServerRegion:   srvReg,
				RouteLabel:     routeLbl,
				ViaAether:      viaAether,
				SavedAtUnix:    time.Now().Unix(),
			}
		}

		markPassConnected := func(bannerText string) *psiphonActiveHandle {
			saved := buildSavedConfig()
			if len(saved.ServerRegion) == 2 && saved.ServerRegion != "AUTO" {
				e.activeCountry.Store(saved.ServerRegion)
			}
			e.markConnected(bannerText, false)
			return &psiphonActiveHandle{
				cancel:          pCancel,
				done:            attemptDone,
				runErrCh:        runErrCh,
				connectedAt:     time.Now(),
				savedConfig:     saved,
				connectedProto:  saved.TunnelProtocol,
				connectedRegion: saved.ServerRegion,
				edgeEndpoint:    saved.EdgeEndpoint,
			}
		}

		for e.running.Load() && time.Now().Before(attemptDeadline) {
			select {
			case <-e.stopCh:
				pCancel()
				closeBridgeConns()
				select {
				case <-attemptDone:
				case <-time.After(1200 * time.Millisecond):
				}
				return nil, false, ""
			case protoName := <-tunnelUpCh:
				connectedViaNotice = true
				if protoName != "" {
					connectedProtoName = protoName
				}
			case rErr := <-runErrCh:
				if rErr != nil {
					errMsg = rErr.Error()
				}
				exitedEarly = true
			case <-time.After(250 * time.Millisecond):
			}
			if exitedEarly {
				break
			}

			// Confirm connected ONLY after genuine Tunnels > 0 notice and live local SOCKS5 accept
			if connectedViaNotice {
				if lnTest, dErr := net.DialTimeout("tcp", psiphonAddrStr, 1200*time.Millisecond); dErr == nil {
					_ = lnTest.Close()
					e.mu.Lock()
					if !e.running.Load() {
						e.mu.Unlock()
						pCancel()
						closeBridgeConns()
						select {
						case <-attemptDone:
						case <-time.After(1200 * time.Millisecond):
						}
						return nil, false, ""
					}
					e.psiphonSocksAddr = psiphonAddrStr
					e.mu.Unlock()
					e.psiphonReady.Store(true)
					routeInfo := ""
					if bridge != nil {
						routeInfo = bridge.lastRouteLabel()
					}
					srvReg, _ := connectedRegion.Load().(string)
					bannerParts := []string{connectedProtoName}
					if srvReg != "" {
						bannerParts = append(bannerParts, srvReg)
					}
					if routeInfo != "" {
						bannerParts = append(bannerParts, routeInfo)
					}
					prefix := "Psiphon متصل"
					if viaAether {
						prefix = "Aether ← Psiphon متصل"
					} else if hasHttpProxy {
						prefix = fmt.Sprintf("Psiphon متصل (پروکسی HTTP %s)", customProxyHostPort)
					}
					h := markPassConnected(fmt.Sprintf("%s (%s)", prefix, strings.Join(bannerParts, " · ")))
					return h, true, ""
				}
			}
		}

		// Failed or timed out -> cancel cleanly and wait for CloseDataStore before returning or starting next pass
		pCancel()
		closeBridgeConns()
		select {
		case <-attemptDone:
		case <-e.stopCh:
			select {
			case <-attemptDone:
			case <-time.After(2500 * time.Millisecond):
			}
			return nil, false, ""
		case <-time.After(6000 * time.Millisecond):
		}
		if e.psiphonDialTracker != nil {
			e.psiphonDialTracker.quarantineRecent(30 * time.Second)
		}
		return nil, false, errMsg
	}

	cdnProto := strings.ToUpper(strings.TrimSpace(e.profile.PsiphonCdnProto))
	if cdnProto == "" {
		cdnProto = "auto"
	}
	var prevLastGood psiphonLastGoodConfig
	hasPrevLastGood := false
	_ = prevLastGood
	lastErrMsg := ""
	tryLastGoodPhase0 := false
	activeDeadline := deadline
	regionPasses := resolvePsiphonRegionPasses(e.profile.PsiphonRegion)
	preferredCountry := regionPasses[0]
	workerTag := "16W"
	if e.profile.isPsiphonBeastMode() {
		workerTag = "Beast 50W"
	}
	preScanned := false
	viaAetherPassAttempts := 0

	for e.running.Load() {
		var activeHandle *psiphonActiveHandle

		if viaAether {
			e.mu.Lock()
			upEng := e.aetherUpstream
			e.mu.Unlock()
			needUp := upEng == nil || !upEng.running.Load() || !upEng.warpReady.Load() || upEng.connectState.Load() == "failed"
			if needUp {
				ap, _, aErr := e.startAetherUpstreamForPsiphon(activeDeadline)
				if aErr != nil {
					lastErrMsg = aErr.Error()
					break
				}
				bridgeAddrPort = ap
			}
		}

		// Phase 0: Save-and-Retry-First (strictly validates mode, chain state, CDN proto/host/provider, and requested region;
		// bypassed in viaAether mode so Aether-chained retries never get locked into a brittle 9s single-server strictHint pass)
		if tryLastGoodPhase0 {
			tryLastGoodPhase0 = false
			if hasPrevLastGood && isPsiphonLastGoodCompatibleWithChain(mode, directProto, cdnProvider, cdnProto, cdnHost, e.profile.PsiphonRegion, viaAether, prevLastGood) && e.running.Load() && time.Until(activeDeadline) > 8*time.Second {
				lgMode := prevLastGood.Mode
				if lgMode == "" {
					lgMode = mode
				}
				lgDirectProto := prevLastGood.DirectProto
				if lgDirectProto == "" {
					lgDirectProto = directProto
				}
				lgCdnProto := prevLastGood.CdnProto
				if lgCdnProto == "" {
					lgCdnProto = cdnProto
				}
				lgCdnProv := prevLastGood.CdnProvider
				if lgCdnProv == "" {
					lgCdnProv = cdnProvider
				}
				lgCdnHost := prevLastGood.CdnHost
				if lgCdnHost == "" {
					lgCdnHost = cdnHost
				}
				lgRegion := ""
				reqReg := strings.ToUpper(strings.TrimSpace(e.profile.PsiphonRegion))
				if reqReg != "" && reqReg != "AUTO" {
					lgRegion = reqReg
				} else {
					lgRegion = strings.ToUpper(strings.TrimSpace(prevLastGood.ServerRegion))
				}

				edgeReachable := true
				if !viaAether && lgMode != "direct" && prevLastGood.EdgeEndpoint != "" {
					e.activeTransport.Store(fmt.Sprintf("Psiphon: تست اول آخرین اتصال موفق (%s)...", prevLastGood.EdgeEndpoint))
					edgeReachable = probePsiphonSavedEdgeReachable(prevLastGood.EdgeEndpoint, lgCdnHost, 1600*time.Millisecond)
				}
				if edgeReachable {
					if bridge != nil {
						mergedEdges := prependUniqueEdge(prevLastGood.EdgeEndpoint, userEdges)
						bridge.setOptions(lgMode, lgDirectProto, lgCdnProv, lgCdnHost, mergedEdges)
						bridge.setPreferredEdge(prevLastGood.EdgeEndpoint, true)
						if prevLastGood.EdgeEndpoint != "" && lgCdnProv != "" {
							bridge.updateVerifiedEdges([]PsiphonCdnScannedEdge{{
								Provider:  lgCdnProv,
								Endpoint:  prevLastGood.EdgeEndpoint,
								Sni:       lgCdnHost,
								LatencyMs: 40,
							}})
						}
					}

					fastBudget := 9 * time.Second
					if rem := time.Until(activeDeadline); rem < fastBudget*2 {
						fastBudget = rem / 2
					}
					hintDesc := prevLastGood.TunnelProtocol
					if hintDesc == "" {
						hintDesc = prevLastGood.RouteLabel
					}
					if hintDesc == "" {
						hintDesc = lgMode
					}
					if !viaAether && prevLastGood.EdgeEndpoint != "" {
						hintDesc = fmt.Sprintf("%s · %s", hintDesc, prevLastGood.EdgeEndpoint)
					}
					if lgRegion != "" {
						hintDesc = fmt.Sprintf("%s · %s", hintDesc, lgRegion)
					}
					h, ok, err0 := runControllerPass(
						0,
						activeDeadline,
						lgMode,
						lgDirectProto,
						lgCdnProto,
						lgCdnProv,
						lgCdnHost,
						lgRegion,
						prevLastGood.TunnelProtocol,
						true,
						fastBudget,
						fmt.Sprintf("Psiphon: تست آخرین اتصال موفق (%s)...", hintDesc),
					)
					if ok && h != nil {
						activeHandle = h
					} else if err0 != "" {
						lastErrMsg = err0
					}
				} else if e.psiphonDialTracker != nil && prevLastGood.EdgeEndpoint != "" {
					if eh, _, sErr := net.SplitHostPort(prevLastGood.EdgeEndpoint); sErr == nil && eh != "" {
						e.psiphonDialTracker.markBad(eh, 30*time.Second)
					}
				}
				if activeHandle == nil && e.running.Load() {
					if bridge != nil {
						bridge.setPreferredEdge("", false)
						bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)
					}
					if viaAether {
						e.activeTransport.Store("مرحله ۲/۲ (Aether ← Psiphon): تست همزمان سرورهای Psiphon...")
					} else {
						e.activeTransport.Store("Psiphon: ورود به تست همزمان همه سرورها...")
					}
				}
			}
		}

		// CDN edge scanner runs when cdn-fronting or turbo-steady is selected (skipped when tunneling via Aether or explicit HTTP proxy)
		ensureCdnScanned := func() {
			if viaAether || hasHttpProxy || preScanned || bridge == nil || !e.running.Load() || time.Until(activeDeadline) <= 8*time.Second {
				return
			}
			preScanned = true
			scanBudget := 2200 * time.Millisecond
			if e.profile.PsiphonDeepScan {
				scanBudget = 4500 * time.Millisecond
				e.activeTransport.Store(fmt.Sprintf("Psiphon (%s): اسکن عمیق (Deep Scan) لبه‌های CDN...", modeLabel))
			}
			edges := scanPsiphonCdnEdgesWithMode(cdnProvider, cdnHost, e.profile.Regime, userEdges, scanBudget, e.profile.PsiphonDeepScan)
			if len(edges) > 0 {
				bridge.updateVerifiedEdges(edges)
				e.activeTransport.Store(fmt.Sprintf("Psiphon (%s): %d لبه تمیز CDN آماده شد (%dms)", modeLabel, len(edges), edges[0].LatencyMs))
			}
		}

		if !viaAether && !hasHttpProxy && activeHandle == nil && (mode == "cdn-fronting" || mode == "turbo-steady") {
			ensureCdnScanned()
		}

		// Native Official-App Pass: unconstrained single concurrent pass across all servers/PoPs (~15s connect)
		if activeHandle == nil && e.running.Load() && time.Until(activeDeadline) > 3*time.Second {
			if bridge != nil {
				bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)
			}
			country := preferredCountry
			countryLabel := country
			if countryLabel == "" {
				countryLabel = "Auto"
			}
			stageDesc := fmt.Sprintf("Auto · %s · %s", workerTag, countryLabel)
			switch mode {
			case "cdn-fronting":
				stageDesc = fmt.Sprintf("CDN Fronting (%s · %s · %s)", cdnProvider, cdnProto, countryLabel)
			case "turbo-steady":
				stageDesc = fmt.Sprintf("توربو ضدافت 4T (%s · %s)", workerTag, countryLabel)
			case "direct":
				stageDesc = fmt.Sprintf("Direct %s (%s · %s)", strings.ToUpper(directProto), workerTag, countryLabel)
			case "conduit":
				stageDesc = fmt.Sprintf("Conduit (%s · %s)", workerTag, countryLabel)
			}

			remTotal := time.Until(activeDeadline)
			passBudget := remTotal
			if viaAether && viaAetherPassAttempts == 0 && remTotal > 75*time.Second {
				// Bound Pass 1 over Aether to 45s so a sticky initial child leg cleanly rotates & recovers in Pass 2
				passBudget = 45 * time.Second
			}
			passPrefix := fmt.Sprintf("Psiphon (%s)", modeLabel)
			softHint := ""
			if viaAether {
				viaAetherPassAttempts++
				passPrefix = fmt.Sprintf("مرحله ۲/۲ (Aether ← Psiphon %s)", modeLabel)
			}
			h, ok, errStr := runControllerPass(
				viaAetherPassAttempts,
				activeDeadline,
				mode,
				directProto,
				cdnProto,
				cdnProvider,
				cdnHost,
				country,
				softHint,
				false,
				passBudget,
				fmt.Sprintf("%s: %s...", passPrefix, stageDesc),
			)
			if ok && h != nil {
				activeHandle = h
			} else if errStr != "" {
				lastErrMsg = errStr
			}
		}

		if activeHandle == nil {
			if viaAether && e.running.Load() && viaAetherPassAttempts < 2 && time.Until(activeDeadline) > 15*time.Second {
				e.activeTransport.Store("مرحله ۱/۲ (Aether ← Psiphon): تعویض مسیر Aether و تلاش مجدد مرحله ۲...")
				e.mu.Lock()
				oldUp := e.aetherUpstream
				e.aetherUpstream = nil
				e.mu.Unlock()
				if oldUp != nil {
					oldUp.Stop()
				}
				e.psiphonDialTracker = newMciDialGuard()
				continue
			}
			break
		}

		// Post-connect monitor: saves last_good after 15s and only switches when the Psiphon tunnel (or child Aether) genuinely exits
		stabilized := false
		shouldSwitch := false

		e.triggerCountryProbeAsync()

		ticker := time.NewTicker(1500 * time.Millisecond)
		for e.running.Load() {
			select {
			case <-e.stopCh:
				ticker.Stop()
				activeHandle.cancel()
				closeBridgeConns()
				select {
				case <-activeHandle.done:
				case <-time.After(2200 * time.Millisecond):
				}
				return
			case <-activeHandle.done:
				shouldSwitch = true
			case rErr := <-activeHandle.runErrCh:
				if rErr != nil {
					lastErrMsg = rErr.Error()
				}
				shouldSwitch = true
			case now := <-ticker.C:
				if viaAether {
					e.mu.Lock()
					upEng := e.aetherUpstream
					e.mu.Unlock()
					if upEng == nil || !upEng.running.Load() || upEng.connectState.Load() == "failed" {
						lastErrMsg = "مسیر مرحله اول Aether قطع شد"
						shouldSwitch = true
						break
					}
				}
				elapsed := now.Sub(activeHandle.connectedAt)
				if !stabilized && elapsed >= 15*time.Second {
					stabilized = true
					latest := activeHandle.savedConfig
					if curReg, _ := e.activeCountry.Load().(string); len(curReg) == 2 {
						latest.ServerRegion = curReg
					}
					if bridge != nil {
						if win := bridge.snapshotWin(); win.EdgeEndpoint != "" {
							latest.EdgeEndpoint = win.EdgeEndpoint
							if win.RouteLabel != "" {
								latest.RouteLabel = win.RouteLabel
							}
						}
					}
					latest.ViaAether = viaAether
					latest.SavedAtUnix = time.Now().Unix()
					prevLastGood = latest
					hasPrevLastGood = false
				}
			}

			if shouldSwitch {
				break
			}
		}
		ticker.Stop()

		if !shouldSwitch || !e.running.Load() {
			activeHandle.cancel()
			closeBridgeConns()
			select {
			case <-activeHandle.done:
			case <-time.After(2200 * time.Millisecond):
			}
			return
		}

		_ = hasPrevLastGood
		if e.psiphonDialTracker != nil {
			if activeHandle.edgeEndpoint != "" {
				if eh, _, sErr := net.SplitHostPort(activeHandle.edgeEndpoint); sErr == nil && eh != "" {
					e.psiphonDialTracker.markBad(eh, 60*time.Second)
				}
			}
			e.psiphonDialTracker.quarantineRecent(45 * time.Second)
		}

		e.psiphonReady.Store(false)
		e.connectState.Store("connecting")
		if viaAether {
			e.activeTransport.Store("Aether ← Psiphon: قطع ناگهانی مسیر؛ اتصال مجدد...")
		} else {
			e.activeTransport.Store("Psiphon: قطع ناگهانی سرور؛ انتقال سریع به سرور جدید...")
		}

		activeHandle.cancel()
		closeBridgeConns()
		select {
		case <-activeHandle.done:
		case <-e.stopCh:
			return
		case <-time.After(2200 * time.Millisecond):
		}

		if bridge != nil {
			bridge.setPreferredEdge("", false)
			bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)
		}
		failoverSec := e.timeoutSec
		if failoverSec < 90 {
			failoverSec = 90
		}
		activeDeadline = time.Now().Add(time.Duration(failoverSec) * time.Second)
	}

	if e.running.Load() {
		failMsg := fmt.Sprintf("اتصال Psiphon (%s) تا %d ثانیه برقرار نشد؛ لطفاً حالت توربو ضدافت (Turbo Steady) یا Auto یا CDN Fronting را امتحان کنید.", modeLabel, e.timeoutSec)
		if hasHttpProxy {
			failMsg = fmt.Sprintf("اتصال Psiphon از طریق پروکسی HTTP (%s) برقرار نشد؛ تنظیمات پروکسی (هاست، پورت یا احراز هویت) را بررسی کنید.", customProxyHostPort)
		} else if viaAether {
			failMsg = fmt.Sprintf("اتصال مرحله دوم Psiphon از طریق Aether (%s) برقرار نشد؛ می‌توانید منطقه را روی Auto بگذارید یا Aether to Psiphon را تست کنید.", modeLabel)
		} else if mode == "cdn-fronting" && preferredCountry != "" {
			failMsg = fmt.Sprintf("در حالت CDN Fronting سرور فعالی برای کشور %s یافت نشد؛ منطقه را روی Auto بگذارید یا از حالت توربو ضدافت استفاده کنید.", preferredCountry)
		}
		if lastErrMsg != "" {
			failMsg += " (" + lastErrMsg + ")"
		}
		e.markFailed(failMsg, "اتصال Psiphon ناموفق")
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

type psiphonBridgeWinDetails struct {
	EdgeEndpoint string
	CdnProvider  string
	CdnHost      string
	RouteLabel   string
}

type psiphonSocksBridge struct {
	regime           string
	optsMu           sync.RWMutex
	mode             string
	directProto      string
	cdnProvider      string
	cdnHost          string
	userEdges        []string
	edgesMu          sync.RWMutex
	edgesByProv      map[string][]string
	allScanned       []string
	guard            *mciDialGuard
	frontIp          string
	attempt          atomic.Int32
	connSeq          atomic.Uint64
	lastRoute        atomic.Value
	preferredEdge    atomic.Value
	preferExactFirst atomic.Bool
	strictWebPorts   atomic.Bool
	winMu            sync.Mutex
	lastWin          psiphonBridgeWinDetails
	totalTxBytes     atomic.Int64
	totalRxBytes     atomic.Int64
	lastTxNano       atomic.Int64
	lastRxNano       atomic.Int64
	connsMu          sync.Mutex
	activeConns      map[net.Conn]struct{}
	stopCh           <-chan struct{}
}

func (b *psiphonSocksBridge) setOptions(mode, directProto, cdnProvider, cdnHost string, userEdges []string) {
	b.optsMu.Lock()
	b.mode = strings.ToLower(strings.TrimSpace(mode))
	b.directProto = strings.ToLower(strings.TrimSpace(directProto))
	b.cdnProvider = strings.ToLower(strings.TrimSpace(cdnProvider))
	b.cdnHost = strings.TrimSpace(cdnHost)
	b.userEdges = append([]string(nil), userEdges...)
	b.optsMu.Unlock()
	b.lastRoute.Store("")
}

func (b *psiphonSocksBridge) snapshotOptions() (mode, directProto, cdnProvider, cdnHost string, userEdges []string) {
	b.optsMu.RLock()
	mode = b.mode
	directProto = b.directProto
	cdnProvider = b.cdnProvider
	cdnHost = b.cdnHost
	if len(b.userEdges) > 0 {
		userEdges = append([]string(nil), b.userEdges...)
	}
	b.optsMu.RUnlock()
	return mode, directProto, cdnProvider, cdnHost, userEdges
}

func (b *psiphonSocksBridge) setPreferredEdge(edge string, exactFirst bool) {
	b.preferredEdge.Store(strings.TrimSpace(edge))
	b.preferExactFirst.Store(exactFirst)
}

func (b *psiphonSocksBridge) resetWin() {
	b.winMu.Lock()
	b.lastWin = psiphonBridgeWinDetails{}
	b.winMu.Unlock()
	b.lastRoute.Store("")
}

func (b *psiphonSocksBridge) recordWin(edgeEP, cdnProv, cdnHost, routeLabel string) {
	b.winMu.Lock()
	b.lastWin = psiphonBridgeWinDetails{
		EdgeEndpoint: strings.TrimSpace(edgeEP),
		CdnProvider:  strings.TrimSpace(cdnProv),
		CdnHost:      strings.TrimSpace(cdnHost),
		RouteLabel:   strings.TrimSpace(routeLabel),
	}
	b.winMu.Unlock()
}

func (b *psiphonSocksBridge) snapshotWin() psiphonBridgeWinDetails {
	b.winMu.Lock()
	defer b.winMu.Unlock()
	return b.lastWin
}

func (b *psiphonSocksBridge) lastRouteLabel() string {
	v, _ := b.lastRoute.Load().(string)
	return v
}

func (b *psiphonSocksBridge) updateVerifiedEdges(edges []PsiphonCdnScannedEdge) {
	b.edgesMu.Lock()
	defer b.edgesMu.Unlock()
	if b.edgesByProv == nil {
		b.edgesByProv = make(map[string][]string)
	}
	var all []string
	for _, ed := range edges {
		b.edgesByProv[ed.Provider] = append(b.edgesByProv[ed.Provider], ed.Endpoint)
		all = append(all, ed.Endpoint)
	}
	b.allScanned = all
}

func (b *psiphonSocksBridge) trackConn(c net.Conn) {
	if c == nil {
		return
	}
	b.connsMu.Lock()
	if b.activeConns == nil {
		b.activeConns = make(map[net.Conn]struct{})
	}
	b.activeConns[c] = struct{}{}
	b.connsMu.Unlock()
}

func (b *psiphonSocksBridge) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	b.connsMu.Lock()
	delete(b.activeConns, c)
	b.connsMu.Unlock()
}

func (b *psiphonSocksBridge) closeAllConns() {
	b.connsMu.Lock()
	conns := make([]net.Conn, 0, len(b.activeConns))
	for c := range b.activeConns {
		conns = append(conns, c)
	}
	b.activeConns = make(map[net.Conn]struct{})
	b.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func rotateSliceByOffset(items []string, offset uint64) []string {
	if len(items) <= 1 || offset == 0 {
		return append([]string(nil), items...)
	}
	shift := int(offset % uint64(len(items)))
	if shift == 0 {
		return append([]string(nil), items...)
	}
	out := make([]string, 0, len(items))
	out = append(out, items[shift:]...)
	out = append(out, items[:shift]...)
	return out
}

// evaluatePsiphonCarrierThrottle detects complete zero-RX DPI blackholing
// without severing legitimate slow or bursty traffic.
func evaluatePsiphonCarrierThrottle(
	txSinceRx int64,
	sinceLastRx time.Duration,
	sinceLastTx time.Duration,
	windowElapsed time.Duration,
	windowTx int64,
	windowRx int64,
) bool {
	_ = windowElapsed
	_ = windowTx
	_ = windowRx
	if txSinceRx >= 64*1024 && sinceLastRx >= 12*time.Second && sinceLastTx <= 5*time.Second {
		return true
	}
	return false
}

func (b *psiphonSocksBridge) buildCandidateTargets(host string, port int) []string {
	return b.buildCandidateTargetsWithSeq(host, port, 0)
}

func (b *psiphonSocksBridge) buildCandidateTargetsWithSeq(host string, port int, seq uint64) []string {
	portStr := strconv.Itoa(port)
	var out []string
	seen := make(map[string]bool)
	addTargetTo := func(dst *[]string, addr string) {
		addr = strings.TrimSpace(addr)
		if addr == "" || seen[addr] {
			return
		}
		hOnly, _, _ := net.SplitHostPort(addr)
		if hOnly == "" {
			hOnly = addr
		}
		if b.guard != nil && b.guard.isBad(hOnly) {
			return
		}
		seen[addr] = true
		*dst = append(*dst, addr)
	}

	snapMode, snapDirectProto, snapCdnProv, _, snapUserEdges := b.snapshotOptions()
	isWebPort := port == 443 || port == 80 || port == 8443 || port == 2053 || port == 2083
	parsedIP := net.ParseIP(host)
	isStrictDirect := snapMode == "direct" && snapDirectProto != "meek" && !isCdnFrontingDomain(host)
	provFallback := snapCdnProv
	if isStrictDirect {
		provFallback = "direct"
	}
	prov := classifyPsiphonCdnProvider(host, provFallback)

	var cdnCandidates []string
	// 0. Saved last-good edge IP stays un-rotated at index 0 when exact-first retry is active
	prefEdge, _ := b.preferredEdge.Load().(string)
	exactFirst := b.preferExactFirst.Load() && prefEdge != ""
	if exactFirst && !isStrictDirect && isWebPort {
		if ph, _, pErr := net.SplitHostPort(prefEdge); pErr == nil && ph != "" {
			addTargetTo(&out, net.JoinHostPort(ph, portStr))
		} else if cleanPref := strings.Trim(prefEdge, "[]"); cleanPref != "" {
			addTargetTo(&out, net.JoinHostPort(cleanPref, portStr))
		}
	}

	// 1. User-supplied clean CDN Edge IPs (Shir-o-Khorshid style) take top priority for CDN fronting dials
	if !isStrictDirect && isWebPort && len(snapUserEdges) > 0 && (snapMode == "cdn-fronting" || snapMode == "auto" || snapMode == "turbo-steady" || isCdnFrontingDomain(host)) {
		for _, ue := range snapUserEdges {
			ue = strings.TrimSpace(ue)
			if uh, _, err := net.SplitHostPort(ue); err == nil && uh != "" {
				addTargetTo(&cdnCandidates, net.JoinHostPort(uh, portStr))
			} else if cleanHost := strings.Trim(ue, "[]"); cleanHost != "" {
				addTargetTo(&cdnCandidates, net.JoinHostPort(cleanHost, portStr))
			}
		}
	}

	// 2. Scanned & curated verified clean CDN edge IPs matching the detected CDN provider
	if !isStrictDirect && isWebPort && parsedIP == nil && prov != "direct" {
		b.edgesMu.RLock()
		if list := b.edgesByProv[prov]; len(list) > 0 {
			for _, ep := range list {
				if eh, _, err := net.SplitHostPort(ep); err == nil {
					addTargetTo(&cdnCandidates, net.JoinHostPort(eh, portStr))
				}
			}
		}
		if prov != "auto" {
			poolKey := prov
			if prov == "fastly" && port == 80 {
				poolKey = "fastly-http"
			}
			for _, ep := range poolForPsiphonProvider(poolKey) {
				if len(cdnCandidates) >= 7 {
					break
				}
				if eh, _, err := net.SplitHostPort(ep); err == nil {
					addTargetTo(&cdnCandidates, net.JoinHostPort(eh, portStr))
				}
			}
		}
		b.edgesMu.RUnlock()
	}

	// Distribute parallel tunnels across distinct CDN edge IPs in Turbo-Steady & Auto modes (skipping rotation during exact-first probe)
	if !exactFirst && len(cdnCandidates) > 1 && seq > 0 && (snapMode == "turbo-steady" || snapMode == "auto") {
		cdnCandidates = rotateSliceByOffset(cdnCandidates, seq)
	}
	out = append(out, cdnCandidates...)

	// 3. DoH / clean resolved A-records for domain targets
	if parsedIP != nil {
		if !isPsiphonSinkholeIP(parsedIP) {
			addTargetTo(&out, net.JoinHostPort(parsedIP.String(), portStr))
		}
	} else {
		for _, ipStr := range resolvePsiphonCleanIPs(host, b.regime) {
			addTargetTo(&out, net.JoinHostPort(ipStr, portStr))
		}
		if len(out) == 0 {
			addTargetTo(&out, net.JoinHostPort(host, portStr))
		}
	}

	// 4. Optional legacy single frontIp fallback
	if !isStrictDirect && b.frontIp != "" && port == 443 && parsedIP == nil && prov != "direct" {
		if fHost, _, fErr := net.SplitHostPort(b.frontIp); fErr == nil && fHost != "" {
			addTargetTo(&out, net.JoinHostPort(fHost, "443"))
		}
	}

	// 5. Fallback scanned CDN edge IPs if hostname isn't resolving in blackout mode
	if !isStrictDirect && b.regime == "blackout" && port == 443 && parsedIP == nil && prov != "direct" && len(out) < 3 {
		b.edgesMu.RLock()
		for _, ep := range b.allScanned {
			if len(out) >= 4 {
				break
			}
			addTargetTo(&out, ep)
		}
		b.edgesMu.RUnlock()
	}

	// 6. Quarantine exhaustion fallback so dialing never returns an empty slice when all edges were marked bad
	if len(out) == 0 {
		if parsedIP != nil {
			out = append(out, net.JoinHostPort(parsedIP.String(), portStr))
		} else {
			for _, ipStr := range resolvePsiphonCleanIPs(host, b.regime) {
				out = append(out, net.JoinHostPort(ipStr, portStr))
			}
			if len(out) == 0 && strings.TrimSpace(host) != "" {
				out = append(out, net.JoinHostPort(strings.TrimSpace(host), portStr))
			}
		}
	}
	return out
}

// racePsiphonDial performs Happy-Eyeballs concurrent dialing across up to 3 candidate targets so blocked IPs never stall.
func (b *psiphonSocksBridge) racePsiphonDial(candidates []string, timeout time.Duration) (net.Conn, string, error) {
	if len(candidates) == 0 {
		return nil, "", errors.New("no dial candidates")
	}
	maxRace := len(candidates)
	raceCap := 3
	staggerMs := 110
	if b.regime == "blackout" {
		raceCap = 4
		staggerMs = 75
	}
	if maxRace > raceCap {
		maxRace = raceCap
	}
	type dialAttempt struct {
		c    net.Conn
		host string
		err  error
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if b.stopCh != nil {
		go func() {
			defer func() { _ = recover() }()
			select {
			case <-b.stopCh:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	if maxRace == 1 {
		d := &net.Dialer{Timeout: timeout}
		c, err := d.DialContext(ctx, "tcp", candidates[0])
		h, _, _ := net.SplitHostPort(candidates[0])
		return c, h, err
	}
	resCh := make(chan dialAttempt, maxRace)

	for i := 0; i < maxRace; i++ {
		addr := candidates[i]
		go func(idx int, tgt string) {
			defer func() { _ = recover() }()
			if idx > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(idx*staggerMs) * time.Millisecond):
				}
			}
			d := &net.Dialer{Timeout: timeout}
			c, err := d.DialContext(ctx, "tcp", tgt)
			h, _, _ := net.SplitHostPort(tgt)
			if err == nil && c != nil {
				select {
				case resCh <- dialAttempt{c: c, host: h}:
				case <-ctx.Done():
					_ = c.Close()
				}
				return
			}
			select {
			case resCh <- dialAttempt{host: h, err: err}:
			case <-ctx.Done():
			}
		}(i, addr)
	}

	var lastErr error
	failures := 0
	for failures < maxRace {
		select {
		case res := <-resCh:
			if res.c != nil && res.err == nil {
				cancel()
				return res.c, res.host, nil
			}
			if res.err != nil {
				lastErr = res.err
				if b.guard != nil && res.host != "" {
					b.guard.markBad(res.host, 20*time.Second)
				}
			}
			failures++
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, "", lastErr
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all psiphon dial candidates failed")
	}
	return nil, "", lastErr
}

// startDirectSocks5Bridge keeps backward-compatible bridge creation forwarding to Psiphon's Anti-DPI bridge.
func startDirectSocks5Bridge(fragSize int, stopCh <-chan struct{}) (net.Listener, netip.AddrPort, error) {
	regime := "normal"
	if fragSize == 0 {
		regime = "standard"
	}
	_, ln, ap, err := startPsiphonSocks5Bridge(regime, nil, "", stopCh)
	return ln, ap, err
}

// startPsiphonSocks5Bridge serves a Shir-o-Khorshid style Multi-CDN Anti-DPI SOCKS5 relay for Psiphon
// supporting TLS-Upgraded Clean-SNI Fronting (pypi.org / digikala.com on :443), HTTP No-SNI Header Splitting (:80),
// TLS ClientHello Record Splitting, and Multi-DoH sinkhole defense.
func startPsiphonSocks5Bridge(
	regime string,
	guard *mciDialGuard,
	frontIp string,
	stopCh <-chan struct{},
) (*psiphonSocksBridge, net.Listener, netip.AddrPort, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, netip.AddrPort{}, err
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(tcpAddr.Port))
	bridge := &psiphonSocksBridge{
		regime:      regime,
		guard:       guard,
		frontIp:     strings.TrimSpace(frontIp),
		edgesByProv: make(map[string][]string),
		activeConns: make(map[net.Conn]struct{}),
		stopCh:      stopCh,
	}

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
			go bridge.serveConn(c)
		}
	}()
	return bridge, ln, ap, nil
}

func (b *psiphonSocksBridge) serveConn(c net.Conn) {
	defer func() { _ = recover() }()
	b.trackConn(c)
	defer func() {
		b.untrackConn(c)
		_ = c.Close()
	}()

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

	isWebPort := port == 443 || port == 80 || port == 8443 || port == 2053 || port == 2083
	// In strict CDN-Fronting mode, reject non-web ports immediately so all 30 workers focus on CDN fronting
	if b.strictWebPorts.Load() && !isWebPort {
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	seq := b.connSeq.Add(1)
	snapMode, _, snapCdnProv, snapCdnHost, _ := b.snapshotOptions()
	allowed, detectedProv, upgradeToTLS, effPort, frontSni, routeLabel := resolveFrontingDialStrategy(
		host, port, snapMode, snapCdnProv, snapCdnHost, seq,
	)
	if !allowed {
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	candidates := b.buildCandidateTargetsWithSeq(host, effPort, seq)
	if len(candidates) == 0 {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	dialTimeout := 4200 * time.Millisecond
	if b.regime == "standard" {
		dialTimeout = 5000 * time.Millisecond
	}
	remote, dialHost, err := b.racePsiphonDial(candidates, dialTimeout)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if b.guard != nil && dialHost != "" {
		b.guard.recordRecent(dialHost)
	}
	if tc, ok := remote.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
		_ = tc.SetReadBuffer(256 * 1024)
		_ = tc.SetWriteBuffer(256 * 1024)
	}

	b.trackConn(remote)
	defer func() {
		b.untrackConn(remote)
		_ = remote.Close()
	}()

	fragRegime := b.regime
	if upgradeToTLS && fragRegime == "standard" {
		// Apply gentle TLS Record Split even in standard mode when DPI is inspecting SNI
		fragRegime = "normal"
	}
	smartConn := &psiphonSmartConn{
		Conn:    remote,
		regime:  fragRegime,
		attempt: int(b.attempt.Load()),
	}
	var dst net.Conn = smartConn

	// Shir-o-Khorshid core trick: upgrade Psiphon's :80 FRONTED-MEEK-HTTP plaintext request
	// into TLS 1.3/1.2 with clean whitelisted SNI (pypi.org / digikala.com) over clean CDN edge :443!
	if upgradeToTLS && frontSni != "" {
		hsCtx, hsCancel := context.WithTimeout(context.Background(), 4200*time.Millisecond)
		tlsConn := tls.Client(smartConn, &tls.Config{
			ServerName:         frontSni,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
			InsecureSkipVerify: true,
		})
		hsErr := tlsConn.HandshakeContext(hsCtx)
		hsCancel()
		if hsErr != nil {
			if b.guard != nil && dialHost != "" {
				b.guard.markBad(dialHost, 30*time.Second)
			}
			_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		b.trackConn(tlsConn)
		defer b.untrackConn(tlsConn)
		dst = tlsConn
	}

	if routeLabel != "" {
		b.lastRoute.Store(routeLabel)
	}
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	var firstReadOk atomic.Bool
	var txTotal atomic.Int64
	var rxTotal atomic.Int64
	var txSinceRx atomic.Int64
	var lastTxNano atomic.Int64
	var lastRxNano atomic.Int64
	nowNano := time.Now().UnixNano()
	lastTxNano.Store(nowNano)
	lastRxNano.Store(nowNano)

	watchStop := make(chan struct{})
	defer close(watchStop)
	if snapMode == "auto" || snapMode == "turbo-steady" || snapMode == "cdn-fronting" || b.regime == "hyper" {
		go func() {
			defer func() { _ = recover() }()
			tk := time.NewTicker(2 * time.Second)
			defer tk.Stop()
			winStart := time.Now()
			winTxBase := txTotal.Load()
			winRxBase := rxTotal.Load()
			for {
				select {
				case <-watchStop:
					return
				case now := <-tk.C:
					curTx := txTotal.Load()
					curRx := rxTotal.Load()
					winElapsed := now.Sub(winStart)
					sinceRx := time.Duration(now.UnixNano() - lastRxNano.Load())
					sinceTx := time.Duration(now.UnixNano() - lastTxNano.Load())
					if evaluatePsiphonCarrierThrottle(
						txSinceRx.Load(),
						sinceRx,
						sinceTx,
						winElapsed,
						curTx-winTxBase,
						curRx-winRxBase,
					) {
						if b.guard != nil && dialHost != "" {
							b.guard.markBad(dialHost, 25*time.Second)
						}
						_ = dst.Close()
						_ = remote.Close()
						return
					}
					if winElapsed >= 10*time.Second {
						winStart = now
						winTxBase = curTx
						winRxBase = curRx
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := socksCopyBufPool.Get().(*[]byte)
		defer socksCopyBufPool.Put(bp)
		cpBuf := *bp
		for {
			n, rErr := c.Read(cpBuf)
			if n > 0 {
				txTotal.Add(int64(n))
				txSinceRx.Add(int64(n))
				nowTs := time.Now().UnixNano()
				lastTxNano.Store(nowTs)
				b.totalTxBytes.Add(int64(n))
				b.lastTxNano.Store(nowTs)
				if _, wErr := dst.Write(cpBuf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		closeMciWriteHalf(dst)
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := socksCopyBufPool.Get().(*[]byte)
		defer socksCopyBufPool.Put(bp)
		cpBuf := *bp
		for {
			n, rErr := dst.Read(cpBuf)
			if n > 0 {
				if firstReadOk.CompareAndSwap(false, true) {
					edgeEP := ""
					if dialHost != "" {
						edgeEP = net.JoinHostPort(dialHost, strconv.Itoa(effPort))
					}
					b.recordWin(edgeEP, detectedProv, frontSni, routeLabel)
				}
				rxTotal.Add(int64(n))
				txSinceRx.Store(0)
				nowTs := time.Now().UnixNano()
				lastRxNano.Store(nowTs)
				b.totalRxBytes.Add(int64(n))
				b.lastRxNano.Store(nowTs)
				if _, wErr := c.Write(cpBuf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		if !firstReadOk.Load() && b.guard != nil && dialHost != "" {
			b.guard.markBad(dialHost, 35*time.Second)
		}
		closeMciWriteHalf(c)
	}()
	wg.Wait()
}

func dialViaSocks5(socksAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	return dialViaSocks5WithAuth(socksAddr, targetAddr, "", "", timeout)
}

func dialViaSocks5WithAuth(socksAddr, targetAddr, username, password string, timeout time.Duration) (net.Conn, error) {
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
	useAuth := strings.TrimSpace(username) != ""
	var greet []byte
	if useAuth {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := c.Write(greet); err != nil {
		_ = c.Close()
		return nil, err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(c, authResp[:]); err != nil || authResp[0] != 0x05 {
		_ = c.Close()
		return nil, errors.New("socks5 auth rejected")
	}
	if authResp[1] == 0x02 {
		if !useAuth || len(username) > 255 || len(password) > 255 {
			_ = c.Close()
			return nil, errors.New("socks5 credentials required")
		}
		authReq := make([]byte, 0, 3+len(username)+len(password))
		authReq = append(authReq, 0x01, byte(len(username)))
		authReq = append(authReq, username...)
		authReq = append(authReq, byte(len(password)))
		authReq = append(authReq, password...)
		if _, err := c.Write(authReq); err != nil {
			_ = c.Close()
			return nil, err
		}
		var uResp [2]byte
		if _, err := io.ReadFull(c, uResp[:]); err != nil || uResp[1] != 0x00 {
			_ = c.Close()
			return nil, errors.New("socks5 username/password rejected")
		}
	} else if authResp[1] != 0x00 {
		_ = c.Close()
		return nil, errors.New("socks5 auth method unsupported")
	}

	var req []byte
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = make([]byte, 0, 10)
			req = append(req, 0x05, 0x01, 0x00, 0x01)
			req = append(req, ip4...)
			req = append(req, byte(pInt>>8), byte(pInt&0xff))
		} else if ip16 := ip.To16(); ip16 != nil {
			req = make([]byte, 0, 22)
			req = append(req, 0x05, 0x01, 0x00, 0x04)
			req = append(req, ip16...)
			req = append(req, byte(pInt>>8), byte(pInt&0xff))
		}
	}
	if req == nil {
		if len(host) > 255 {
			_ = c.Close()
			return nil, errors.New("socks5 target host too long")
		}
		req = make([]byte, 0, 7+len(host))
		req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
		req = append(req, host...)
		req = append(req, byte(pInt>>8), byte(pInt&0xff))
	}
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
	return probeSocks5TargetWithAuth(socksAddr, host, port, sni, "", "", timeout)
}

func probeSocks5TargetWithAuth(socksAddr, host string, port uint16, sni, username, password string, timeout time.Duration) error {
	c, err := dialViaSocks5WithAuth(socksAddr, net.JoinHostPort(host, strconv.Itoa(int(port))), username, password, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))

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

	// Verify port 443 with a REAL TLS handshake through the V2Ray tunnel (prevents fake local SOCKS5 success!)
	serverName := sni
	if serverName == "" {
		serverName = host
	}
	tConn := tls.Client(c, &tls.Config{
		ServerName: serverName,
		RootCAs:    getRamerVerifiedRootCAs(),
		MinVersion: tls.VersionTLS12,
	})
	hCtx, hCancel := context.WithTimeout(context.Background(), timeout)
	defer hCancel()
	return tConn.HandshakeContext(hCtx)
}

func mciRandByte() byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return b[0]
}

// mciFragmentingConn splits initial outgoing TCP writes (both TLS 1.2/1.3 ClientHello
// AND non-TLS OSSH/SSH/HTTP handshakes) into irregular sub-segments with micro-delays
// so MCI DPI cannot fingerprint or retroactively shape any TCP relay tunnel.
type mciFragmentingConn struct {
	net.Conn
	fragMin        int
	fragMax        int
	maxFragWrites  int
	fragLimitBytes int
	noDelay        bool
	mu             sync.Mutex
	writesDone     int
}

func (c *mciFragmentingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	maxWrites := c.maxFragWrites
	if maxWrites <= 0 {
		maxWrites = 1
	}
	fMin := c.fragMin
	if fMin <= 0 {
		fMin = 8
	}
	fMax := c.fragMax
	if fMax < fMin {
		fMax = fMin + 6
	}

	if c.writesDone < maxWrites && len(p) > fMin {
		c.writesDone++
		limit := len(p)
		if c.fragLimitBytes > 0 && limit > c.fragLimitBytes {
			limit = c.fragLimitBytes
		}
		span := fMax - fMin + 1
		written := 0
		for off := 0; off < limit; {
			step := fMin + (int(mciRandByte()) % span)
			end := off + step
			if end > limit {
				end = limit
			}
			n, err := c.Conn.Write(p[off:end])
			written += n
			if err != nil {
				return written, err
			}
			off = end
			if off < limit && !c.noDelay {
				time.Sleep(time.Duration(1+(int(mciRandByte())%4)) * time.Millisecond)
			}
		}
		if limit < len(p) {
			n2, err2 := c.Conn.Write(p[limit:])
			written += n2
			return written, err2
		}
		return written, nil
	}
	return c.Conn.Write(p)
}

func (c *mciFragmentingConn) CloseWrite() error {
	if wc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}
	return nil
}

// mciDialGuard remembers recently dialed non-probe remote relay IPs and temporarily
// quarantines IPs that stalled or throttled after handshake so fresh Psiphon runs skip them.
type mciDialGuard struct {
	mu       sync.Mutex
	recent   []string
	badUntil map[string]time.Time
}

func newMciDialGuard() *mciDialGuard {
	return &mciDialGuard{
		badUntil: make(map[string]time.Time),
	}
}

func isMciProtectedProbeHost(host string) bool {
	switch strings.TrimSpace(host) {
	case "1.1.1.1", "1.0.0.1", "8.8.8.8", "104.16.123.96", "104.16.124.96", "162.159.135.42", "162.159.198.1", "188.114.97.3", "speed.cloudflare.com", "cloudflare-dns.com", "cp.cloudflare.com":
		return true
	default:
		return false
	}
}

func (g *mciDialGuard) recordRecent(host string) {
	if g == nil || host == "" || isMciProtectedProbeHost(host) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, r := range g.recent {
		if r == host {
			return
		}
	}
	if len(g.recent) >= 16 {
		g.recent = append(g.recent[1:], host)
	} else {
		g.recent = append(g.recent, host)
	}
}

func (g *mciDialGuard) markBad(host string, dur time.Duration) {
	if g == nil || host == "" || isMciProtectedProbeHost(host) {
		return
	}
	g.mu.Lock()
	g.badUntil[host] = time.Now().Add(dur)
	g.mu.Unlock()
}

func (g *mciDialGuard) isBad(host string) bool {
	if g == nil || host == "" || isMciProtectedProbeHost(host) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	exp, ok := g.badUntil[host]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(g.badUntil, host)
		return false
	}
	return true
}

func (g *mciDialGuard) quarantineRecent(dur time.Duration) {
	if g == nil {
		return
	}
	g.mu.Lock()
	until := time.Now().Add(dur)
	for _, h := range g.recent {
		if !isMciProtectedProbeHost(h) {
			g.badUntil[h] = until
		}
	}
	g.recent = nil
	g.mu.Unlock()
}

type mciDnsCacheEntry struct {
	ip        string
	expiresAt time.Time
}

var (
	mciDnsCacheMu sync.Mutex
	mciDnsCache   = make(map[string]mciDnsCacheEntry)
)

func isIranSinkholeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// MCI / Iran DPI DNS hijacking subnet (10.10.34.0/24)
	return ip4[0] == 10 && ip4[1] == 10 && ip4[2] == 34
}

func resolveMciCleanIPv4(host string) string {
	clean := strings.TrimSpace(host)
	if clean == "" {
		return ""
	}
	mciDnsCacheMu.Lock()
	if ent, ok := mciDnsCache[clean]; ok && time.Now().Before(ent.expiresAt) {
		mciDnsCacheMu.Unlock()
		return ent.ip
	}
	mciDnsCacheMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", clean); err == nil {
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil && !isIranSinkholeIP(ip4) {
				resolved := ip4.String()
				mciDnsCacheMu.Lock()
				mciDnsCache[clean] = mciDnsCacheEntry{ip: resolved, expiresAt: time.Now().Add(3 * time.Minute)}
				mciDnsCacheMu.Unlock()
				return resolved
			}
		}
	}

	// Fallback to TLS-fragmented Cloudflare DoH if carrier DNS failed or sinkholed to 10.10.34.*
	if q := buildDNSQueryPacket(clean, 1); q != nil {
		tmpEng := &Engine{httpClient: newFragmentedHTTPClient(12)}
		if resp, err := tmpEng.resolveViaDoH(q); err == nil {
			if ipStr := extractFirstARecord(resp); ipStr != "" {
				if parsed := net.ParseIP(ipStr); parsed != nil && !isIranSinkholeIP(parsed) {
					mciDnsCacheMu.Lock()
					mciDnsCache[clean] = mciDnsCacheEntry{ip: ipStr, expiresAt: time.Now().Add(3 * time.Minute)}
					mciDnsCacheMu.Unlock()
					return ipStr
				}
			}
		}
	}
	return ""
}

func closeMciWriteHalf(w any) {
	switch c := w.(type) {
	case interface{ CloseWrite() error }:
		_ = c.CloseWrite()
	case *net.TCPConn:
		_ = c.CloseWrite()
	case *mciFragmentingConn:
		if tc, ok := c.Conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
}

func StopTunnel() {
	defer func() { _ = recover() }()
	// Signal teardown AND close the detached TUN fd immediately BEFORE blocking on lifecycleMu/upstream cleanup
	// so Android VpnService status-bar icon & tun0 interface drop instantaneously even on stalled uplinks.
	activeMu.Lock()
	peekEng := activeEngine
	if peekEng != nil {
		peekEng.closeTunAndInterruptFast()
	}
	activeMu.Unlock()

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
	defer func() { _ = recover() }()
	activeMu.Lock()
	eng := activeEngine
	activeMu.Unlock()
	if eng == nil || eng.stopping.Load() || !eng.running.Load() {
		return fmt.Sprintf(`{"running":false,"tun_active":false,"connect_state":"idle","warp_ready":false,"proxy_ready":false,"active_warp_endpoint":"","country_code":"","transport":"قطع","last_error":"","bytes_up":0,"bytes_down":0,"xray_version":%q}`, xraycore.Version())
	}
	tr, _ := eng.activeTransport.Load().(string)
	ep, _ := eng.activeWarpEP.Load().(string)
	cc, _ := eng.activeCountry.Load().(string)
	lerr, _ := eng.lastError.Load().(string)
	cstate, _ := eng.connectState.Load().(string)
	if cstate == "" {
		cstate = "connecting"
	}

	var up, down int64
	tunStatsMu.RLock()
	if tunEngineOn && !eng.stopping.Load() && eng.running.Load() {
		snap := statistic.DefaultManager.Snapshot()
		up = int64(snap.UploadTotal) - eng.baseUp
		down = int64(snap.DownloadTotal) - eng.baseDown
	}
	tunStatsMu.RUnlock()
	if up < 0 {
		up = 0
	}
	if down < 0 {
		down = 0
	}
	if manualUp := eng.bytesUp.Load(); manualUp > up {
		up = manualUp
	}
	if manualDown := eng.bytesDown.Load(); manualDown > down {
		down = manualDown
	}

	torUp := eng.getTorUpstreamSocksAddr()
	return fmt.Sprintf(
		`{"running":%t,"tun_active":%t,"connect_state":%q,"connect_timeout_sec":%d,"warp_ready":%t,"proxy_ready":%t,"active_warp_endpoint":%q,"country_code":%q,"transport":%q,"last_error":%q,"regime":%q,"bytes_up":%d,"bytes_down":%d,"xray_version":%q,"tor_upstream_socks":%q}`,
		eng.running.Load(),
		eng.tunActive.Load(),
		cstate,
		eng.timeoutSec,
		eng.warpReady.Load(),
		eng.proxyReady.Load(),
		ep,
		cc,
		tr,
		lerr,
		eng.profile.Regime,
		up,
		down,
		xraycore.Version(),
		torUp,
	)
}

// MeasureLivePingJSON measures end-to-end RTT through the currently running VPN session without disrupting the tunnel.
func MeasureLivePingJSON() string {
	type livePingResp struct {
		Ok      bool   `json:"ok"`
		DelayMs int64  `json:"delay_ms"`
		Error   string `json:"error"`
	}
	encodeResp := func(ok bool, ms int64, errStr string) string {
		b, _ := json.Marshal(livePingResp{Ok: ok, DelayMs: ms, Error: errStr})
		return string(b)
	}

	defer func() { _ = recover() }()

	activeMu.Lock()
	eng := activeEngine
	activeMu.Unlock()
	if eng == nil || eng.stopping.Load() || !eng.running.Load() {
		return encodeResp(false, -1, "tunnel not connected")
	}
	cstate, _ := eng.connectState.Load().(string)
	if cstate != "connected" {
		return encodeResp(false, -1, "tunnel not ready")
	}

	if isDnsTunnelMode(eng.profile.Mode) && resolveEffectiveDnsEngine(eng.profile) == "doh" {
		dnsQuery := []byte{
			0x12, 0x35, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			10, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 3, 'c', 'o', 'm', 0,
			0x00, 0x01, 0x00, 0x01,
		}
		start := time.Now()
		if _, err := eng.resolveViaDoH(dnsQuery); err == nil {
			ms := time.Since(start).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			return encodeResp(true, ms, "")
		}
		startUdp := time.Now()
		if _, err := eng.resolveViaUDPResolvers(dnsQuery); err == nil {
			ms := time.Since(startUdp).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			return encodeResp(true, ms, "")
		}
		return encodeResp(false, -1, "dns resolver timeout")
	}

	socksAddr, sUser, sPass := eng.activeInternalSocksAddr()
	if strings.TrimSpace(socksAddr) == "" {
		if activeTarget, ok := activeSocksTarget.Load().(string); ok {
			socksAddr = strings.TrimSpace(activeTarget)
			sUser, sPass = "", ""
		}
	}
	if socksAddr == "" {
		return encodeResp(false, -1, "active proxy address unavailable")
	}

	type pingTarget struct {
		host string
		port uint16
		sni  string
	}
	targets := []pingTarget{
		{host: "cp.cloudflare.com", port: 80, sni: ""},
		{host: "www.gstatic.com", port: 80, sni: ""},
		{host: "1.1.1.1", port: 443, sni: "cloudflare-dns.com"},
	}

	var lastErr error
	for _, tgt := range targets {
		if eng.stopping.Load() || !eng.running.Load() {
			return encodeResp(false, -1, "tunnel stopped")
		}
		start := time.Now()
		if err := probeSocks5TargetWithAuth(socksAddr, tgt.host, tgt.port, tgt.sni, sUser, sPass, 4500*time.Millisecond); err == nil {
			ms := time.Since(start).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			return encodeResp(true, ms, "")
		} else {
			lastErr = err
		}
	}
	errMsg := "timeout"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	return encodeResp(false, -1, errMsg)
}

func normalizeShadowsocksMethodGo(raw string) string {
	m := strings.ToLower(strings.TrimSpace(raw))
	if m == "" {
		return "aes-256-gcm"
	}
	switch m {
	case "plain", "dummy", "none":
		return "none"
	case "chacha20-poly1305", "xchacha20-poly1305", "aead_chacha20_poly1305":
		return "chacha20-ietf-poly1305"
	case "aead_aes_256_gcm", "aes-256-ietf-gcm":
		return "aes-256-gcm"
	case "aead_aes_128_gcm", "aes-128-ietf-gcm":
		return "aes-128-gcm"
	case "aead_aes_192_gcm", "aes-192-ietf-gcm":
		return "aes-192-gcm"
	case "chacha20":
		return "chacha20-ietf"
	case "2022-blake3-chacha20-ietf-poly1305":
		return "2022-blake3-chacha20-poly1305"
	default:
		return m
	}
}

// FetchExitIPInfoJSON queries HTTPS IP/ISP metadata endpoints STRICTLY through the active
// tunnel's local SOCKS5 proxy with remote DNS resolution (no direct fallback, zero real-IP leak).
// Quality/fraud/risk scores are intentionally never extracted or returned.
func FetchExitIPInfoJSON() string {
	type exitIpResp struct {
		Ok          bool     `json:"ok"`
		IP          string   `json:"ip"`
		CountryCode string   `json:"country_code"`
		CountryName string   `json:"country_name"`
		City        string   `json:"city"`
		Region      string   `json:"region"`
		Lat         *float64 `json:"lat,omitempty"`
		Lon         *float64 `json:"lon,omitempty"`
		Org         string   `json:"org"`
		ISP         string   `json:"isp"`
		ASN         string   `json:"asn"`
		IPTypeLabel string   `json:"ip_type_label"`
		Source      string   `json:"source"`
		Error       string   `json:"error,omitempty"`
	}
	encodeErr := func(msg string) string {
		b, _ := json.Marshal(exitIpResp{Ok: false, Error: msg})
		return string(b)
	}
	defer func() { _ = recover() }()

	activeMu.Lock()
	eng := activeEngine
	activeMu.Unlock()
	if eng == nil || eng.stopping.Load() || !eng.running.Load() {
		return encodeErr("tunnel not connected")
	}
	cstate, _ := eng.connectState.Load().(string)
	if cstate != "connected" {
		return encodeErr("tunnel not ready")
	}

	var tunnelDial func(ctx context.Context, network, addr string) (net.Conn, error)
	if eng.profile.ProxyViaWarpInWarp {
		if wgN := eng.getActiveMciWgNet(); wgN != nil {
			tunnelDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return wgN.DialContext(ctx, network, addr)
			}
		}
	} else {
		switch eng.profile.Mode {
		case "aether", "warp":
			if wgN := eng.getActiveMciWgNet(); wgN != nil {
				tunnelDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return wgN.DialContext(ctx, network, addr)
				}
			}
		case "ikev2", "relay", "ikev2-eap":
			if ikSess := eng.getIkev2Sess(); ikSess != nil && ikSess.tnet != nil {
				tunnelDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return ikSess.tnet.DialContext(ctx, network, addr)
				}
			}
		case "wireguard", "wg", "amneziawg", "awg":
			if awgSess := eng.getAmneziaSess(); awgSess != nil {
				tunnelDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return awgSess.Dial(ctx, network, addr)
				}
			}
		default:
			if isDnsTunnelMode(eng.profile.Mode) {
				tunnelDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return eng.dialDnsTunnelTarget(ctx, addr)
				}
			}
		}
	}
	if tunnelDial == nil {
		socksAddr, sUser, sPass := eng.activeInternalSocksAddr()
		if strings.TrimSpace(socksAddr) == "" {
			if activeTarget, ok := activeSocksTarget.Load().(string); ok {
				socksAddr = strings.TrimSpace(activeTarget)
				sUser, sPass = "", ""
			}
		}
		if strings.TrimSpace(socksAddr) == "" {
			return encodeErr("active proxy address unavailable")
		}
		tunnelDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := 9 * time.Second
			if dl, ok := ctx.Deadline(); ok {
				if rem := time.Until(dl); rem > 0 && rem < d {
					d = rem
				}
			}
			return dialViaSocks5WithAuth(socksAddr, addr, sUser, sPass, d)
		}
	}

	transport := &http.Transport{
		DialContext: tunnelDial,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    getRamerVerifiedRootCAs(),
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   4500 * time.Millisecond,
	}

	fetchMap := func(ctx context.Context, endpoint string) map[string]any {
		req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
		if err != nil {
			return nil
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "RAM-VPN/1.6.1")
		resp, err := client.Do(req)
		if err != nil {
			return nil
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if err != nil || len(body) == 0 {
			return nil
		}
		var out map[string]any
		if err := json.Unmarshal(body, &out); err != nil {
			return nil
		}
		return out
	}

	strField := func(m map[string]any, key string) string {
		if m == nil {
			return ""
		}
		if v, ok := m[key].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	boolField := func(m map[string]any, key string) bool {
		if m == nil {
			return false
		}
		if v, ok := m[key].(bool); ok {
			return v
		}
		return false
	}
	floatField := func(m map[string]any, key string) *float64 {
		if m == nil {
			return nil
		}
		switch v := m[key].(type) {
		case float64:
			if v == 0 {
				return nil
			}
			cp := v
			return &cp
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				return &f
			}
		}
		return nil
	}
	asnField := func(v any) string {
		switch t := v.(type) {
		case float64:
			if t > 0 {
				return fmt.Sprintf("AS%.0f", t)
			}
		case string:
			s := strings.TrimSpace(t)
			if s == "" {
				return ""
			}
			if strings.HasPrefix(strings.ToUpper(s), "AS") {
				return strings.Split(s, " ")[0]
			}
			if _, err := strconv.Atoi(s); err == nil {
				return "AS" + s
			}
		}
		return ""
	}
	isWordChar := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
	}
	hasWholeToken := func(haystack, needle string) bool {
		if needle == "" || haystack == "" {
			return false
		}
		idx := 0
		for {
			pos := strings.Index(haystack[idx:], needle)
			if pos < 0 {
				return false
			}
			start := idx + pos
			end := start + len(needle)
			leftOk := start == 0 || !isWordChar(haystack[start-1])
			rightOk := end == len(haystack) || !isWordChar(haystack[end])
			if leftOk && rightOk {
				return true
			}
			idx = start + 1
		}
	}

	type providerObs struct {
		name        string
		priority    int
		weight      int
		ip          string
		countryCode string
		countryName string
		city        string
		region      string
		lat         *float64
		lon         *float64
		org         string
		isp         string
		asn         string
		typeVotes   map[string]int
		isTor       bool
		isVPN       bool
		isProxy     bool
	}

	parseIpapiIs := func(obj map[string]any) *providerObs {
		if obj == nil {
			return nil
		}
		ip := strField(obj, "ip")
		if ip == "" {
			return nil
		}
		loc, _ := obj["location"].(map[string]any)
		comp, _ := obj["company"].(map[string]any)
		asnObj, _ := obj["asn"].(map[string]any)
		obs := &providerObs{
			name:        "ipapi.is",
			priority:    1,
			weight:      2,
			ip:          ip,
			countryCode: strings.ToUpper(strField(loc, "country_code")),
			countryName: strField(loc, "country"),
			city:        strField(loc, "city"),
			region:      strField(loc, "state"),
			lat:         floatField(loc, "latitude"),
			lon:         floatField(loc, "longitude"),
			org:         strField(comp, "name"),
			isp:         strField(asnObj, "org"),
			typeVotes:   map[string]int{},
			isTor:       boolField(obj, "is_tor"),
			isVPN:       boolField(obj, "is_vpn"),
			isProxy:     boolField(obj, "is_proxy"),
		}
		if obs.org == "" {
			obs.org = obs.isp
		}
		if asnObj != nil {
			obs.asn = asnField(asnObj["asn"])
		}
		compType := strings.ToLower(strField(comp, "type"))
		asnType := strings.ToLower(strField(asnObj, "type"))
		if boolField(obj, "is_datacenter") || compType == "hosting" || asnType == "hosting" {
			obs.typeVotes["Data Center / Hosting"] += 3
		}
		if boolField(obj, "is_mobile") {
			obs.typeVotes["Mobile"] += 3
		}
		if boolField(obj, "is_residential") {
			obs.typeVotes["Residential / ISP"] += 3
		} else if !boolField(obj, "is_datacenter") && !boolField(obj, "is_mobile") && (compType == "isp" || asnType == "isp") {
			obs.typeVotes["Residential / ISP"] += 2
		}
		if compType == "education" || asnType == "education" {
			obs.typeVotes["Education"] += 2
		}
		if compType == "government" || asnType == "government" {
			obs.typeVotes["Government"] += 2
		}
		if !boolField(obj, "is_datacenter") && !boolField(obj, "is_mobile") && !boolField(obj, "is_residential") && (compType == "business" || asnType == "business") {
			obs.typeVotes["Business"] += 2
		}
		return obs
	}

	parseIpwhoIs := func(obj map[string]any) *providerObs {
		if obj == nil || !boolField(obj, "success") {
			return nil
		}
		ip := strField(obj, "ip")
		if ip == "" {
			return nil
		}
		connObj, _ := obj["connection"].(map[string]any)
		secObj, _ := obj["security"].(map[string]any)
		obs := &providerObs{
			name:        "ipwho.is",
			priority:    3,
			weight:      2,
			ip:          ip,
			countryCode: strings.ToUpper(strField(obj, "country_code")),
			countryName: strField(obj, "country"),
			city:        strField(obj, "city"),
			region:      strField(obj, "region"),
			lat:         floatField(obj, "latitude"),
			lon:         floatField(obj, "longitude"),
			isp:         strField(connObj, "isp"),
			org:         strField(connObj, "org"),
			typeVotes:   map[string]int{},
			isTor:       boolField(secObj, "tor"),
			isVPN:       boolField(secObj, "vpn"),
			isProxy:     boolField(secObj, "proxy"),
		}
		if connObj != nil {
			obs.asn = asnField(connObj["asn"])
			connType := strings.ToLower(strField(connObj, "type"))
			switch connType {
			case "hosting", "datacenter", "data center":
				obs.typeVotes["Data Center / Hosting"] += 2
			case "mobile", "cellular":
				obs.typeVotes["Mobile"] += 2
			case "isp", "residential":
				obs.typeVotes["Residential / ISP"] += 2
			case "education":
				obs.typeVotes["Education"] += 2
			case "government":
				obs.typeVotes["Government"] += 2
			case "business":
				obs.typeVotes["Business"] += 2
			}
		}
		if boolField(secObj, "hosting") {
			obs.typeVotes["Data Center / Hosting"] += 3
		}
		return obs
	}

	parseIpinfoIo := func(obj map[string]any) *providerObs {
		if obj == nil {
			return nil
		}
		ip := strField(obj, "ip")
		if ip == "" {
			return nil
		}
		obs := &providerObs{
			name:        "ipinfo.io",
			priority:    2,
			weight:      2,
			ip:          ip,
			countryCode: strings.ToUpper(strField(obj, "country")),
			city:        strField(obj, "city"),
			region:      strField(obj, "region"),
			typeVotes:   map[string]int{},
		}
		if loc := strField(obj, "loc"); strings.Contains(loc, ",") {
			parts := strings.SplitN(loc, ",", 2)
			if f, err := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64); err == nil {
				obs.lat = &f
			}
			if f, err := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64); err == nil {
				obs.lon = &f
			}
		}
		orgRaw := strField(obj, "org")
		if strings.HasPrefix(strings.ToUpper(orgRaw), "AS") {
			tok := strings.SplitN(orgRaw, " ", 2)
			obs.asn = tok[0]
			if len(tok) == 2 {
				obs.org = strings.TrimSpace(tok[1])
				obs.isp = strings.TrimSpace(tok[1])
			}
		} else if orgRaw != "" {
			obs.org = orgRaw
			obs.isp = orgRaw
		}
		return obs
	}

	parseIpSb := func(obj map[string]any) *providerObs {
		if obj == nil {
			return nil
		}
		ip := strField(obj, "ip")
		if ip == "" {
			return nil
		}
		return &providerObs{
			name:        "ip.sb",
			priority:    4,
			weight:      1,
			ip:          ip,
			countryCode: strings.ToUpper(strField(obj, "country_code")),
			countryName: strField(obj, "country"),
			city:        strField(obj, "city"),
			region:      strField(obj, "region"),
			lat:         floatField(obj, "latitude"),
			lon:         floatField(obj, "longitude"),
			isp:         strField(obj, "isp"),
			org:         strField(obj, "organization"),
			asn:         asnField(obj["asn"]),
			typeVotes:   map[string]int{},
		}
	}

	parseIpapiCo := func(obj map[string]any) *providerObs {
		if obj == nil || boolField(obj, "error") {
			return nil
		}
		ip := strField(obj, "ip")
		if ip == "" {
			return nil
		}
		orgVal := strField(obj, "org")
		return &providerObs{
			name:        "ipapi.co",
			priority:    5,
			weight:      1,
			ip:          ip,
			countryCode: strings.ToUpper(strField(obj, "country_code")),
			countryName: strField(obj, "country_name"),
			city:        strField(obj, "city"),
			region:      strField(obj, "region"),
			lat:         floatField(obj, "latitude"),
			lon:         floatField(obj, "longitude"),
			org:         orgVal,
			isp:         orgVal,
			asn:         asnField(obj["asn"]),
			typeVotes:   map[string]int{},
		}
	}

	parseFreeIpApi := func(obj map[string]any) *providerObs {
		if obj == nil {
			return nil
		}
		ip := strField(obj, "ipAddress")
		if ip == "" {
			return nil
		}
		return &providerObs{
			name:        "freeipapi.com",
			priority:    6,
			weight:      1,
			ip:          ip,
			countryCode: strings.ToUpper(strField(obj, "countryCode")),
			countryName: strField(obj, "countryName"),
			city:        strField(obj, "cityName"),
			region:      strField(obj, "regionName"),
			lat:         floatField(obj, "latitude"),
			lon:         floatField(obj, "longitude"),
			typeVotes:   map[string]int{},
			isProxy:     boolField(obj, "isProxy"),
		}
	}

	type providerSpec struct {
		url   string
		parse func(map[string]any) *providerObs
	}
	runTier := func(specs []providerSpec, budget time.Duration) []*providerObs {
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		var wg sync.WaitGroup
		var mu sync.Mutex
		var out []*providerObs
		for _, sp := range specs {
			spec := sp
			wg.Add(1)
			go func() {
				defer func() { _ = recover() }()
				defer wg.Done()
				if obs := spec.parse(fetchMap(ctx, spec.url)); obs != nil {
					mu.Lock()
					out = append(out, obs)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		return out
	}

	// Query 4 diverse HTTPS providers concurrently for fast consensus (< ~1-2s typical, <= 4.5s worst case).
	primarySpecs := []providerSpec{
		{url: "https://api.ipapi.is/", parse: parseIpapiIs},
		{url: "https://ipinfo.io/json", parse: parseIpinfoIo},
		{url: "https://ipwho.is/", parse: parseIpwhoIs},
		{url: "https://api.ip.sb/geoip", parse: parseIpSb},
	}
	observations := runTier(primarySpecs, 4500*time.Millisecond)

	// Query backup HTTPS providers only when consensus or structured metadata is incomplete.
	hasCountryCount := 0
	hasStructuredType := false
	for _, obs := range observations {
		if isValidIsoCountry(obs.countryCode) {
			hasCountryCount++
		}
		if len(obs.typeVotes) > 0 {
			hasStructuredType = true
		}
	}
	if len(observations) == 0 || hasCountryCount < 2 || (!hasStructuredType && len(observations) < 3) {
		fallbackSpecs := []providerSpec{
			{url: "https://ipapi.co/json/", parse: parseIpapiCo},
			{url: "https://freeipapi.com/api/json", parse: parseFreeIpApi},
		}
		observations = append(observations, runTier(fallbackSpecs, 3800*time.Millisecond)...)
	}

	if len(observations) == 0 {
		return encodeErr("exit ip lookup failed via active tunnel")
	}

	// Deterministic priority ordering for clean tie-breaking (ipapi.is -> ipinfo.io -> ipwho.is -> ip.sb -> ipapi.co -> freeipapi.com).
	for i := 0; i < len(observations); i++ {
		for j := i + 1; j < len(observations); j++ {
			if observations[j].priority < observations[i].priority {
				observations[i], observations[j] = observations[j], observations[i]
			}
		}
	}

	// 1) Pick consensus IP by weighted frequency (guards against split-route mixing).
	ipWeights := map[string]int{}
	bestIP := ""
	bestIPWeight := -1
	bestIPPriority := 999
	for _, obs := range observations {
		ipWeights[obs.ip] += obs.weight
	}
	for _, obs := range observations {
		w := ipWeights[obs.ip]
		if w > bestIPWeight || (w == bestIPWeight && obs.priority < bestIPPriority) {
			bestIPWeight = w
			bestIP = obs.ip
			bestIPPriority = obs.priority
		}
	}

	var matching []*providerObs
	for _, obs := range observations {
		if obs.ip == bestIP {
			matching = append(matching, obs)
		}
	}
	if len(matching) == 0 {
		return encodeErr("exit ip lookup failed via active tunnel")
	}

	// 2) Majority-vote CountryCode across matching-IP providers (resolves multi-country / Anycast IP disagreements cleanly).
	countryWeights := map[string]int{}
	countryFirstPrio := map[string]int{}
	for _, obs := range matching {
		if !isValidIsoCountry(obs.countryCode) {
			continue
		}
		countryWeights[obs.countryCode] += obs.weight
		if prev, ok := countryFirstPrio[obs.countryCode]; !ok || obs.priority < prev {
			countryFirstPrio[obs.countryCode] = obs.priority
		}
	}
	bestCountry := ""
	bestCountryWeight := -1
	bestCountryPrio := 999
	for cc, w := range countryWeights {
		p := countryFirstPrio[cc]
		if w > bestCountryWeight || (w == bestCountryWeight && p < bestCountryPrio) {
			bestCountry = cc
			bestCountryWeight = w
			bestCountryPrio = p
		}
	}

	merged := exitIpResp{
		IP:          bestIP,
		CountryCode: bestCountry,
	}
	sources := []string{}
	addUniqueFlag := func(list *[]string, label string) {
		for _, existing := range *list {
			if existing == label {
				return
			}
		}
		*list = append(*list, label)
	}
	mergeIfEmpty := func(dst *string, val string) {
		if *dst == "" && strings.TrimSpace(val) != "" {
			*dst = strings.TrimSpace(val)
		}
	}

	flags := []string{}
	typeTotals := map[string]int{}
	hasTor := false
	hasVPN := false
	hasProxy := false

	// Prefer geographic details from providers that agree with the winning consensus country.
	for _, obs := range matching {
		sources = append(sources, obs.name)
		if bestCountry == "" || obs.countryCode == bestCountry {
			mergeIfEmpty(&merged.CountryName, obs.countryName)
			mergeIfEmpty(&merged.City, obs.city)
			mergeIfEmpty(&merged.Region, obs.region)
			if merged.Lat == nil {
				merged.Lat = obs.lat
			}
			if merged.Lon == nil {
				merged.Lon = obs.lon
			}
		}
		mergeIfEmpty(&merged.Org, obs.org)
		mergeIfEmpty(&merged.ISP, obs.isp)
		mergeIfEmpty(&merged.ASN, obs.asn)
		for k, v := range obs.typeVotes {
			typeTotals[k] += v
		}
		if obs.isTor {
			hasTor = true
		}
		if obs.isVPN {
			hasVPN = true
		}
		if obs.isProxy {
			hasProxy = true
		}
	}
	// Fallback location fields if consensus country had no city/lat/lon yet.
	for _, obs := range matching {
		mergeIfEmpty(&merged.CountryName, obs.countryName)
		mergeIfEmpty(&merged.City, obs.city)
		mergeIfEmpty(&merged.Region, obs.region)
		if merged.Lat == nil {
			merged.Lat = obs.lat
		}
		if merged.Lon == nil {
			merged.Lon = obs.lon
		}
	}

	if merged.Org == "" && merged.ISP != "" {
		merged.Org = merged.ISP
	}
	if merged.ISP == "" && merged.Org != "" {
		merged.ISP = merged.Org
	}

	// 3) Select primary IP type strictly from weighted structured votes first; otherwise use whole-token keyword hints.
	// Never blindly stamp unrecognized ISPs/providers as "Business".
	typeOrder := []string{
		"Data Center / Hosting",
		"Mobile",
		"Residential / ISP",
		"Education",
		"Government",
		"Business",
	}
	winningType := ""
	winningScore := 0
	for _, candidate := range typeOrder {
		if sc := typeTotals[candidate]; sc > winningScore {
			winningScore = sc
			winningType = candidate
		}
	}

	if winningType == "" {
		combined := strings.ToLower(merged.Org + " " + merged.ISP)
		dcHints := []string{
			"hetzner", "ovh", "ovhcloud", "digitalocean", "cloudflare", "amazon", "aws",
			"google cloud", "azure", "linode", "akamai", "vultr", "contabo", "scaleway",
			"choopa", "m247", "oracle cloud", "hosting", "datacenter", "data center",
			"vps", "dedicated server", "colocation", "colo", "leaseweb", "frantech",
			"buyvm", "kamatera", "ionos", "gcore", "upcloud", "fastly", "packethub",
			"datacamp", "tzulo", "zenlayer", "datapacket", "melbicom", "aeza",
			"stark industries", "worldstream", "nforce", "hostinger", "namecheap",
			"godaddy", "softlayer", "ibm cloud", "alibaba", "tencent", "psychz",
			"quadranet", "colocrossing", "multacom", "cogent", "serverius", "cdn77",
			"bunnyway", "cherry servers", "netcup", "timeweb", "pq hosting", "hostkey",
			"xtom", "misaka", "greencloud", "racknerd", "dedipath", "hosthatch",
			"clodo", "vdsina", "beget", "selectel", "ipvolume", "pfcloud",
			"proton", "mullvad", "nordvpn", "surfshark", "expressvpn", "cyberghost",
			"windscribe", "clouvider", "performive", "he.net", "hurricane electric",
		}
		mobHints := []string{
			"mobile", "cellular", "wireless", "lte", "5g", "t-mobile", "vodafone",
			"verizon wireless", "at&t mobility", "sprint", "ee limited", "three uk",
			"hutchison", "docomo", "softbank", "o2", "salt mobile",
		}
		resHints := []string{
			"telecom", "telekom", "comcast", "verizon", "at&t", "orange", "broadband",
			"cable", "fiber", "fibre", "dsl", "residential", "telefonica", "glasfaser",
			"british telecom", "bt group", "virgin media", "rogers", "bell canada",
			"charter", "spectrum", "cox communications", "centurylink", "frontier",
			"telstra", "optus", "sky broadband", "talktalk", "swisscom", "kpn",
			"ziggo", "free sas", "bouygues", "sfr", "fastweb", "movistar", "jio",
			"airtel", "bsnl", "singtel", "starhub", "turkcell", "turk telekom",
			"etisalat", "du telecom", "shaw", "telus", "videotron", "a1 telekom",
			"magenta", "sunrise", "tim s.p.a",
		}
		eduHints := []string{"university", "college", "academic", "research network"}
		govHints := []string{"government", "ministry", "public administration"}

		for _, kw := range dcHints {
			if hasWholeToken(combined, kw) {
				winningType = "Data Center / Hosting"
				break
			}
		}
		if winningType == "" {
			for _, kw := range mobHints {
				if hasWholeToken(combined, kw) {
					winningType = "Mobile"
					break
				}
			}
		}
		if winningType == "" {
			for _, kw := range resHints {
				if hasWholeToken(combined, kw) {
					winningType = "Residential / ISP"
					break
				}
			}
		}
		if winningType == "" {
			for _, kw := range eduHints {
				if hasWholeToken(combined, kw) {
					winningType = "Education"
					break
				}
			}
		}
		if winningType == "" {
			for _, kw := range govHints {
				if hasWholeToken(combined, kw) {
					winningType = "Government"
					break
				}
			}
		}
	}

	if winningType != "" {
		addUniqueFlag(&flags, winningType)
	}
	if hasTor || isTorMode(eng.profile.Mode) {
		addUniqueFlag(&flags, "Tor")
	}
	if hasVPN {
		addUniqueFlag(&flags, "VPN")
	}
	if hasProxy {
		addUniqueFlag(&flags, "Proxy")
	}
	if len(flags) == 0 {
		addUniqueFlag(&flags, "Unknown")
	}

	if !eng.stopping.Load() && isValidIsoCountry(merged.CountryCode) {
		eng.activeCountry.Store(merged.CountryCode)
	}
	merged.IPTypeLabel = strings.Join(flags, " · ")
	merged.Source = strings.Join(sources, "+")
	merged.Ok = true
	b, err := json.Marshal(merged)
	if err != nil {
		return encodeErr("marshal failed")
	}
	return string(b)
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

func (e *Engine) trackClientConn(c net.Conn) {
	if c == nil {
		return
	}
	e.clientConnsMu.Lock()
	if e.clientConns == nil {
		e.clientConns = make(map[net.Conn]struct{})
	}
	e.clientConns[c] = struct{}{}
	e.clientConnsMu.Unlock()
}

func (e *Engine) untrackClientConn(c net.Conn) {
	if c == nil {
		return
	}
	e.clientConnsMu.Lock()
	delete(e.clientConns, c)
	e.clientConnsMu.Unlock()
}

func (e *Engine) closeAllClientConns() {
	e.clientConnsMu.Lock()
	conns := make([]net.Conn, 0, len(e.clientConns))
	for c := range e.clientConns {
		conns = append(conns, c)
	}
	e.clientConns = make(map[net.Conn]struct{})
	e.clientConnsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (e *Engine) Stop() {
	e.stopping.Store(true)
	e.stopOnce.Do(func() {
		defer func() { _ = recover() }()
		e.running.Store(false)
		e.warpReady.Store(false)
		e.psiphonReady.Store(false)
		e.torReady.Store(false)
		e.dnsReady.Store(false)
		e.proxyReady.Store(false)
		close(e.stopCh)

		e.mu.Lock()
		pCancel := e.psiphonCancel
		e.psiphonCancel = nil
		pBridge := e.psiphonBridgeLn
		e.psiphonBridgeLn = nil
		pBridgeSrv := e.psiphonBridgeSrv
		e.psiphonBridgeSrv = nil
		pDone := e.psiphonDone
		e.psiphonDone = nil
		pTmpDir := e.psiphonTempDir
		e.psiphonTempDir = ""
		e.psiphonSocksAddr = ""
		aetherUp := e.aetherUpstream
		e.aetherUpstream = nil
		ikSess := e.ikev2Sess
		e.ikev2Sess = nil
		dnsSess := e.dnsSession
		e.dnsSession = nil
		awgSess := e.awgSess
		e.awgSess = nil
		ffSess := e.firefoxSess
		e.firefoxSess = nil
		xsrv := e.xrayServer
		e.xrayServer = nil
		sshCli := e.sshClient
		e.sshClient = nil
		ln := e.listener
		e.listener = nil
		httpLn := e.httpListener
		e.httpListener = nil
		intLn := e.internalListener
		e.internalListener = nil
		e.mu.Unlock()

		// 1. Immediately detach & close TUN fd + local client sockets FIRST so Android drops VPN route instantaneously.
		e.closeTunAndInterruptFast()
		closeAllAnyTlsPoolSessions()

		// 2. Cancel Psiphon & close all local/upstream client sockets synchronously FIRST so blocked dials unwind rapidly.
		if pCancel != nil {
			pCancel()
		}
		if pBridge != nil {
			_ = pBridge.Close()
		}
		if pBridgeSrv != nil {
			pBridgeSrv.closeAllConns()
		}
		if aetherUp != nil {
			aetherUp.closeTunAndInterruptFast()
			aetherUp.mu.Lock()
			upLn := aetherUp.listener
			aetherUp.listener = nil
			aetherUp.mu.Unlock()
			if upLn != nil {
				_ = upLn.Close()
			}
			aetherUp.closeAllMciLegs()
		}
		if ln != nil {
			_ = ln.Close()
		}
		if httpLn != nil {
			_ = httpLn.Close()
		}
		if intLn != nil {
			_ = intLn.Close()
		}
		e.closeAllClientConns()

		var stopWg sync.WaitGroup
		if dnsSess != nil {
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				dnsSess.close()
			}()
		}
		if awgSess != nil {
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				awgSess.Close()
			}()
		}
		if ikSess != nil {
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				ikSess.Close()
			}()
		}
		if ffSess != nil {
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				ffSess.close()
			}()
		}
		if xsrv != nil {
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				_ = xsrv.Close()
			}()
		}
		if sshCli != nil {
			_ = sshCli.Close()
		}
		stopWg.Add(1)
		go func() {
			defer stopWg.Done()
			defer func() { _ = recover() }()
			e.closeAllMciLegs()
			e.warpMu.Lock()
			dev := e.wgDevice
			e.wgDevice = nil
			e.wgNet = nil
			e.warpMu.Unlock()
			if dev != nil {
				dev.Close()
			}
		}()

		if e.tunPumpDone != nil {
			pumpDone := e.tunPumpDone
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				<-pumpDone
			}()
		}

		// Wait for pDone (CloseDataStore) cleanly so sequential Psiphon connects never overlap DataStore teardown.
		if pDone != nil {
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				select {
				case <-pDone:
				case <-time.After(6500 * time.Millisecond):
				}
			}()
		}
		if aetherUp != nil {
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				aetherUp.Stop()
			}()
		}

		allDone := make(chan struct{})
		go func() {
			defer func() { _ = recover() }()
			stopWg.Wait()
			close(allDone)
		}()
		waitTimeout := 1800 * time.Millisecond
		if pDone != nil || aetherUp != nil {
			waitTimeout = 7500 * time.Millisecond
		}
		select {
		case <-allDone:
		case <-time.After(waitTimeout):
		}
		_ = pTmpDir
	})
}

func (e *Engine) serveSocksLoopOn(ln net.Listener, requireAuth bool) {
	defer func() { _ = recover() }()
	for e.running.Load() && ln != nil {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-e.stopCh:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					time.Sleep(25 * time.Millisecond)
					continue
				}
				return
			}
		}
		go e.handleClientConnWithAuth(conn, requireAuth)
	}
}

func (e *Engine) serveHttpProxyLoop(ln net.Listener) {
	defer func() { _ = recover() }()
	for e.running.Load() && ln != nil {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-e.stopCh:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					time.Sleep(25 * time.Millisecond)
					continue
				}
				return
			}
		}
		go e.handleHttpProxyConn(conn)
	}
}

func (e *Engine) handleHttpProxyConn(conn net.Conn) {
	defer func() { _ = recover() }()
	e.trackClientConn(conn)
	defer func() {
		e.untrackClientConn(conn)
		_ = conn.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(conn, 16*1024)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	expectedUser := strings.TrimSpace(e.profile.ProxyAuthUser)
	if expectedUser != "" {
		authHdr := strings.TrimSpace(req.Header.Get("Proxy-Authorization"))
		authorized := false
		if strings.HasPrefix(strings.ToLower(authHdr), "basic ") {
			decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(authHdr[6:]))
			if decErr == nil {
				parts := strings.SplitN(string(decoded), ":", 2)
				if len(parts) == 2 && parts[0] == expectedUser && parts[1] == e.profile.ProxyAuthPass {
					authorized = true
				}
			}
		}
		if !authorized {
			_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"RAM VPN Proxy\"\r\nConnection: close\r\n\r\n")
			return
		}
	}

	socksAddr, sUser, sPass := e.activeInternalSocksAddr()

	if strings.EqualFold(req.Method, http.MethodConnect) {
		target := strings.TrimSpace(req.Host)
		if target == "" && req.URL != nil {
			target = req.URL.Host
		}
		if !strings.Contains(target, ":") {
			target += ":443"
		}
		up, uErr := dialViaSocks5WithAuth(socksAddr, target, sUser, sPass, 12*time.Second)
		if uErr != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			return
		}
		defer up.Close()
		if _, wErr := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); wErr != nil {
			return
		}
		var clientWrapped net.Conn = conn
		if br.Buffered() > 0 {
			buffered := make([]byte, br.Buffered())
			_, _ = io.ReadFull(br, buffered)
			clientWrapped = &socksClientConn{Conn: conn, preBuf: buffered, preReplied: true}
			_ = flushPeekedToRemote(clientWrapped, up)
		}
		e.pipeBidirectional(clientWrapped, up)
		return
	}

	target := strings.TrimSpace(req.Host)
	if target == "" && req.URL != nil {
		target = req.URL.Host
	}
	if target == "" {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	if !strings.Contains(target, ":") {
		target += ":80"
	}
	up, uErr := dialViaSocks5WithAuth(socksAddr, target, sUser, sPass, 12*time.Second)
	if uErr != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer up.Close()

	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.RequestURI = ""
	if req.URL != nil {
		req.URL.Scheme = ""
		req.URL.Host = ""
	}
	if wErr := req.Write(up); wErr != nil {
		return
	}
	e.pipeBidirectional(conn, up)
}

func (e *Engine) handleClientConn(conn net.Conn) {
	e.handleClientConnWithAuth(conn, strings.TrimSpace(e.profile.ProxyAuthUser) != "")
}

func (e *Engine) handleClientConnWithAuth(conn net.Conn, requireAuth bool) {
	defer func() { _ = recover() }()
	e.trackClientConn(conn)
	defer func() {
		e.untrackClientConn(conn)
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
	if requireAuth && strings.TrimSpace(e.profile.ProxyAuthUser) != "" {
		hasUserPass := false
		for i := 0; i < nMethods; i++ {
			if buf[i] == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x02})
		var verLen [2]byte
		if _, err := io.ReadFull(conn, verLen[:]); err != nil || verLen[0] != 0x01 {
			return
		}
		uLen := int(verLen[1])
		uBuf := make([]byte, uLen)
		if _, err := io.ReadFull(conn, uBuf); err != nil {
			return
		}
		var pLenB [1]byte
		if _, err := io.ReadFull(conn, pLenB[:]); err != nil {
			return
		}
		pBuf := make([]byte, int(pLenB[0]))
		if _, err := io.ReadFull(conn, pBuf); err != nil {
			return
		}
		if string(uBuf) != strings.TrimSpace(e.profile.ProxyAuthUser) || string(pBuf) != e.profile.ProxyAuthPass {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = conn.Write([]byte{0x01, 0x00})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x00})
	}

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

	if e.profile.AdBlocker && isAdDomain(targetHost) {
		_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	domesticAllowed := e.hasDomesticBypassEnabled()
	isDomestic := domesticAllowed && (isDomesticDomain(targetHost, e.profile.DomesticSuffixes) || isDomesticTargetIP(targetHost))

	var clientConn net.Conn = conn
	if !isDomestic && domesticAllowed && (port == 443 || port == 80 || port == 8080 || port == 8443) {
		// Pre-reply SOCKS5 success to coax the client's TLS ClientHello / HTTP request,
		// then sniff SNI or HTTP Host header so raw IP connections to Iranian sites bypass the VPN cleanly.
		if _, wErr := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); wErr != nil {
			return
		}
		peekBuf := make([]byte, 1500)
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		pn, _ := conn.Read(peekBuf)
		_ = conn.SetReadDeadline(time.Time{})
		var peeked []byte
		if pn > 0 {
			peeked = append([]byte(nil), peekBuf[:pn]...)
			if sniffed := extractInitialHostFromPayload(peeked); sniffed != "" && isDomesticDomain(sniffed, e.profile.DomesticSuffixes) {
				isDomestic = true
				cacheDomesticIP(targetHost)
			}
		}
		clientConn = &socksClientConn{Conn: conn, preBuf: peeked, preReplied: true}
	}

	if isDomestic {
		upstream, err := net.DialTimeout("tcp", targetAddr, 7*time.Second)
		if err != nil {
			replySocks5Outcome(clientConn, 0x04)
			return
		}
		defer upstream.Close()
		replySocks5Outcome(clientConn, 0x00)
		if fErr := flushPeekedToRemote(clientConn, upstream); fErr != nil {
			return
		}
		e.pipeBidirectional(clientConn, upstream)
		return
	}

	switch {
	case isAetherMode(e.profile.Mode) || (!e.isChildUpstream && e.profile.ProxyViaWarpInWarp):
		e.handleMciWarpStream(clientConn, targetAddr)
		return

	case e.profile.Mode == "psiphon":
		if !e.psiphonReady.Load() {
			replySocks5Outcome(clientConn, 0x05)
			return
		}
		if sshCli := e.getSshClient(); sshCli != nil {
			sConn, err := sshCli.Dial("tcp", targetAddr)
			if err != nil {
				replySocks5Outcome(clientConn, 0x04)
				return
			}
			defer sConn.Close()
			replySocks5Outcome(clientConn, 0x00)
			if fErr := flushPeekedToRemote(clientConn, sConn); fErr != nil {
				return
			}
			e.pipeBidirectional(clientConn, sConn)
			return
		}
		if pAddr := e.getPsiphonSocksAddr(); pAddr != "" {
			pConn, err := dialViaSocks5(pAddr, targetAddr, 12*time.Second)
			if err != nil {
				replySocks5Outcome(clientConn, 0x04)
				return
			}
			defer pConn.Close()
			replySocks5Outcome(clientConn, 0x00)
			if fErr := flushPeekedToRemote(clientConn, pConn); fErr != nil {
				return
			}
			e.pipeBidirectional(clientConn, pConn)
			return
		}
		replySocks5Outcome(clientConn, 0x05)
		return

	case isTorMode(e.profile.Mode):
		e.handleTorStream(clientConn, targetAddr)
		return

	case isIkev2Mode(e.profile.Mode):
		e.handleIkev2Stream(clientConn, targetAddr)
		return

	case isWireguardEngineMode(e.profile.Mode):
		e.handleAmneziaWgStream(clientConn, targetAddr)
		return

	case isDnsTunnelMode(e.profile.Mode):
		e.handleDnsTunnelStream(clientConn, targetAddr)
		return

	case isAnyTlsEngineMode(e.profile.Mode):
		e.handleAnyTlsStream(clientConn, targetAddr)
		return

	case isSnellEngineMode(e.profile.Mode):
		e.handleSnellStream(clientConn, targetAddr)
		return

	case isFirefoxMode(e.profile.Mode):
		e.handleFirefoxStream(clientConn, targetAddr)
		return

	default:
		replySocks5Outcome(clientConn, 0x05)
	}
}

var socksCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 256*1024)
		return &b
	},
}

func (e *Engine) pipeBidirectional(client net.Conn, remote io.ReadWriteCloser) {
	tuneTcpConnForSpeed(client)
	if rc, ok := remote.(net.Conn); ok {
		tuneTcpConnForSpeed(rc)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := socksCopyBufPool.Get().(*[]byte)
		defer socksCopyBufPool.Put(bp)
		n, _ := io.CopyBuffer(remote, client, *bp)
		e.bytesUp.Add(n)
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
		if wc, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else if c, ok := remote.(net.Conn); ok {
			_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		} else {
			_ = remote.Close()
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := socksCopyBufPool.Get().(*[]byte)
		defer socksCopyBufPool.Put(bp)
		n, _ := io.CopyBuffer(client, remote, *bp)
		e.bytesDown.Add(n)
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
		if wc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	wg.Wait()
	_ = remote.Close()
	_ = client.Close()
}

func (e *Engine) handleUDPAssociate(ctrlConn net.Conn) {
	defer func() { _ = recover() }()
	bindIP := net.IPv4(127, 0, 0, 1)
	replyIP := net.IPv4(127, 0, 0, 1)
	if tcpLocal, ok := ctrlConn.LocalAddr().(*net.TCPAddr); ok && tcpLocal != nil && tcpLocal.IP != nil {
		if ip4 := tcpLocal.IP.To4(); ip4 != nil {
			if ip4.IsUnspecified() {
				bindIP = net.IPv4zero
				replyIP = net.IPv4(127, 0, 0, 1)
			} else {
				bindIP = ip4
				replyIP = ip4
			}
		} else if tcpLocal.IP.To16() != nil && !tcpLocal.IP.IsUnspecified() {
			bindIP = tcpLocal.IP
			replyIP = tcpLocal.IP
		}
	}
	udpNet := "udp4"
	if bindIP.To4() == nil {
		udpNet = "udp6"
	}
	udpConn, err := net.ListenUDP(udpNet, &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			_, _ = ctrlConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		replyIP = net.IPv4(127, 0, 0, 1)
	}
	defer udpConn.Close()

	localAddr, ok := udpConn.LocalAddr().(*net.UDPAddr)
	if !ok || localAddr == nil {
		_, _ = ctrlConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var reply []byte
	if r4 := replyIP.To4(); r4 != nil {
		reply = []byte{0x05, 0x00, 0x00, 0x01, r4[0], r4[1], r4[2], r4[3], byte(localAddr.Port >> 8), byte(localAddr.Port & 0xff)}
	} else {
		r16 := replyIP.To16()
		reply = make([]byte, 22)
		reply[0], reply[1], reply[2], reply[3] = 0x05, 0x00, 0x00, 0x04
		copy(reply[4:20], r16)
		reply[20] = byte(localAddr.Port >> 8)
		reply[21] = byte(localAddr.Port & 0xff)
	}
	if _, err := ctrlConn.Write(reply); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer func() { _ = recover() }()
		defer close(done)
		_, _ = io.Copy(io.Discard, ctrlConn)
	}()

	go func() {
		defer func() { _ = recover() }()
		<-done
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

	if e.profile.AdBlocker {
		if port == 53 {
			if qDom := extractDNSQueryDomain(payload); qDom != "" && isAdDomain(qDom) {
				if nx := buildDNSNXDomainResponse(payload); len(nx) > 0 {
					e.bytesDown.Add(int64(len(nx)))
					out := append(append([]byte(nil), hdr...), nx...)
					_, _ = udpConn.WriteToUDP(out, clientAddr)
				}
				return
			}
		} else if isAdDomain(host) {
			return
		}
	}

	if e.hasDomesticBypassEnabled() {
		if port == 53 {
			if qDom := extractDNSQueryDomain(payload); qDom != "" && isDomesticDomain(qDom, e.profile.DomesticSuffixes) && !(e.profile.AiUnlockEnabled && isAiUnlockDomain(qDom)) {
				if resp, err := e.resolveDomesticDirectDNS(payload); err == nil && len(resp) > 0 {
					for _, ansIP := range extractAllARecords(resp) {
						cacheDomesticIP(ansIP)
					}
					e.bytesDown.Add(int64(len(resp)))
					out := append(append([]byte(nil), hdr...), resp...)
					_, _ = udpConn.WriteToUDP(out, clientAddr)
					return
				}
			}
		} else if !(e.profile.AiUnlockEnabled && isAiUnlockDomain(host)) && (isDomesticDomain(host, e.profile.DomesticSuffixes) || isDomesticTargetIP(host)) {
			// Direct UDP (e.g. QUIC UDP:443 to Iranian domains/IPs) bypasses foreign VPN tunnels cleanly
			dstAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err == nil {
				if remote, dErr := net.DialUDP("udp", nil, dstAddr); dErr == nil {
					defer remote.Close()
					_ = remote.SetDeadline(time.Now().Add(4 * time.Second))
					if _, wErr := remote.Write(payload); wErr == nil {
						rbuf := make([]byte, 4096)
						if rn, rErr := remote.Read(rbuf); rErr == nil && rn > 0 {
							e.bytesDown.Add(int64(rn))
							out := append(append([]byte(nil), hdr...), rbuf[:rn]...)
							_, _ = udpConn.WriteToUDP(out, clientAddr)
							return
						}
					}
				}
			}
			return
		}
	}

	useWarpInWarp := isAetherMode(e.profile.Mode) || (!e.isChildUpstream && e.profile.ProxyViaWarpInWarp)

	if port == 53 && useWarpInWarp {
		if resp, err := e.resolveMciFastDNS(payload); err == nil && len(resp) > 0 {
			e.bytesDown.Add(int64(len(resp)))
			out := append(append([]byte(nil), hdr...), resp...)
			_, _ = udpConn.WriteToUDP(out, clientAddr)
			return
		}
		if e.profile.ProxyViaWarpInWarp {
			return
		}
	}

	// Route ALL Psiphon DNS queries strictly through the Psiphon tunnel via DNS-over-TCP,
	// and drop all non-DNS UDP (especially UDP:443 QUIC) so browsers/apps fall back cleanly to TCP.
	if e.profile.Mode == "psiphon" {
		if port == 53 {
			if resp, err := e.resolvePsiphonTunneledDNS(payload); err == nil && len(resp) > 0 {
				e.bytesDown.Add(int64(len(resp)))
				out := append(append([]byte(nil), hdr...), resp...)
				_, _ = udpConn.WriteToUDP(out, clientAddr)
			}
		}
		return
	}

	if isTorMode(e.profile.Mode) {
		if port == 53 {
			if resp, err := e.resolveTorTunneledDNS(payload); err == nil && len(resp) > 0 {
				e.bytesDown.Add(int64(len(resp)))
				out := append(append([]byte(nil), hdr...), resp...)
				_, _ = udpConn.WriteToUDP(out, clientAddr)
			}
		}
		return
	}

	if isIkev2Mode(e.profile.Mode) {
		_ = e.handleIkev2UDP(udpConn, clientAddr, hdr, payload, host, port)
		return
	}

	if isWireguardEngineMode(e.profile.Mode) && !e.profile.ProxyViaWarpInWarp {
		e.handleAmneziaWgUDP(udpConn, clientAddr, hdr, payload, host, port)
		return
	}

	if isDnsTunnelMode(e.profile.Mode) {
		if port == 53 {
			if resp, err := e.resolveDnsViaActiveTunnel(payload); err == nil && len(resp) > 0 {
				e.bytesDown.Add(int64(len(resp)))
				out := append(append([]byte(nil), hdr...), resp...)
				_, _ = udpConn.WriteToUDP(out, clientAddr)
			}
		}
		return
	}

	if isFirefoxMode(e.profile.Mode) {
		if port == 53 {
			if resp, err := e.resolveFirefoxTunneledDNS(payload); err == nil && len(resp) > 0 {
				e.bytesDown.Add(int64(len(resp)))
				out := append(append([]byte(nil), hdr...), resp...)
				_, _ = udpConn.WriteToUDP(out, clientAddr)
			}
		}
		return
	}

	// Prevent QUIC UDP:443 leaks when running pure TCP MASQUE without UDP WireGuard leg
	if useWarpInWarp && port == 443 && e.hasTcpOnlyActiveMasqueLeg() {
		return
	}

	curNet := e.getActiveMciWgNet()
	if curNet == nil {
		curNet = e.getWgNet()
	}
	if useWarpInWarp && e.warpReady.Load() && curNet != nil {
		ctx, cancel := e.contextWithStopTimeout(5 * time.Second)
		wgUDP, err := curNet.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(port)))
		cancel()
		if err == nil {
			defer wgUDP.Close()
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

	if e.profile.KillSwitch || e.profile.ProxyViaWarpInWarp {
		return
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
	defer remote.Close()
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

type psiphonWireDnsCacheEntry struct {
	resp      []byte
	expiresAt time.Time
}

var (
	psiphonWireDnsMu    sync.Mutex
	psiphonWireDnsCache = make(map[string]psiphonWireDnsCacheEntry)
)

func dnsWireQuestionKey(query []byte) string {
	if len(query) <= 14 {
		return ""
	}
	off := 12
	for off < len(query) {
		l := int(query[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || off+l > len(query) {
			return ""
		}
		off += l
	}
	if off+4 > len(query) {
		return ""
	}
	return strings.ToLower(string(query[12:off+4]))
}

// dnsWireHasSinkholeIP inspects RFC 1035 IPv4 A records in a raw DNS wire response
// and flags Iran/MCI DPI sinkhole answers (10.10.34.0/24).
func dnsWireHasSinkholeIP(pkt []byte) bool {
	if len(pkt) < 12 {
		return false
	}
	ancount := int(binary.BigEndian.Uint16(pkt[6:8]))
	qdcount := int(binary.BigEndian.Uint16(pkt[4:6]))
	if ancount == 0 {
		return false
	}
	skipName := func(off int) int {
		for jumps := 0; off < len(pkt) && jumps < 16; jumps++ {
			l := int(pkt[off])
			if l == 0 {
				return off + 1
			}
			if l&0xc0 == 0xc0 {
				if off+2 > len(pkt) {
					return len(pkt)
				}
				return off + 2
			}
			off += 1 + l
		}
		return len(pkt)
	}
	off := 12
	for q := 0; q < qdcount && off < len(pkt); q++ {
		off = skipName(off)
		off += 4
	}
	for a := 0; a < ancount && off+10 <= len(pkt); a++ {
		off = skipName(off)
		if off+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[off : off+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdLen > len(pkt) {
			break
		}
		if rrType == 1 && rdLen == 4 {
			if pkt[off] == 10 && pkt[off+1] == 10 && pkt[off+2] == 34 {
				return true
			}
		}
		off += rdLen
	}
	return false
}

// resolvePsiphonTunneledDNS resolves raw UDP:53 DNS wire packets strictly inside the active
// Psiphon tunnel via RFC 1035 DNS-over-TCP (2-byte length prefix), preventing censored ISP DNS leaks.
func (e *Engine) resolvePsiphonTunneledDNS(query []byte) ([]byte, error) {
	if len(query) <= 12 {
		return nil, errors.New("invalid dns query")
	}
	if !e.psiphonReady.Load() {
		return nil, errors.New("psiphon tunnel not ready")
	}

	qKey := dnsWireQuestionKey(query)
	if qKey != "" {
		psiphonWireDnsMu.Lock()
		ent, ok := psiphonWireDnsCache[qKey]
		psiphonWireDnsMu.Unlock()
		if ok && time.Now().Before(ent.expiresAt) && len(ent.resp) >= 12 {
			cloned := append([]byte(nil), ent.resp...)
			cloned[0] = query[0]
			cloned[1] = query[1]
			return cloned, nil
		}
	}

	resolvers := []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	qDom := extractDNSQueryDomain(query)
	var priority []string
	if e.profile.AiUnlockEnabled && isAiUnlockDomain(qDom) && strings.TrimSpace(e.profile.AiUnlockDns) != "" {
		aIPs, _ := parseCustomDnsSpec(e.profile.AiUnlockDns)
		for _, ip := range aIPs {
			priority = append(priority, net.JoinHostPort(ip, "53"))
		}
	} else if e.profile.CustomDnsEnabled && strings.TrimSpace(e.profile.CustomDns) != "" {
		cIPs, _ := parseCustomDnsSpec(e.profile.CustomDns)
		for _, ip := range cIPs {
			priority = append(priority, net.JoinHostPort(ip, "53"))
		}
	}
	if len(priority) > 0 {
		resolvers = appendUniqueStrings(priority, resolvers)
	}
	socksAddr := e.getPsiphonSocksAddr()
	sshCli := e.getSshClient()
	if socksAddr == "" && sshCli == nil {
		return nil, errors.New("no active psiphon transport for dns")
	}

	tcpPkt := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(tcpPkt[:2], uint16(len(query)))
	copy(tcpPkt[2:], query)

	var lastErr error
	for _, rAddr := range resolvers {
		if !e.running.Load() {
			break
		}
		var c net.Conn
		var dErr error
		if socksAddr != "" {
			c, dErr = dialViaSocks5(socksAddr, rAddr, 4*time.Second)
		} else if sshCli != nil {
			c, dErr = sshCli.Dial("tcp", rAddr)
		}
		if dErr != nil || c == nil {
			lastErr = dErr
			continue
		}
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, wErr := c.Write(tcpPkt); wErr != nil {
			_ = c.Close()
			lastErr = wErr
			continue
		}
		var lenBuf [2]byte
		if _, rErr := io.ReadFull(c, lenBuf[:]); rErr != nil {
			_ = c.Close()
			lastErr = rErr
			continue
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 4096 {
			_ = c.Close()
			lastErr = errors.New("invalid tunneled dns response length")
			continue
		}
		respBuf := make([]byte, respLen)
		if _, rErr := io.ReadFull(c, respBuf); rErr != nil {
			_ = c.Close()
			lastErr = rErr
			continue
		}
		_ = c.Close()
		if dnsWireHasSinkholeIP(respBuf) {
			lastErr = errors.New("dns sinkhole rejected")
			continue
		}
		if qKey != "" {
			psiphonWireDnsMu.Lock()
			if len(psiphonWireDnsCache) > 512 {
				psiphonWireDnsCache = make(map[string]psiphonWireDnsCacheEntry)
			}
			psiphonWireDnsCache[qKey] = psiphonWireDnsCacheEntry{
				resp:      append([]byte(nil), respBuf...),
				expiresAt: time.Now().Add(45 * time.Second),
			}
			psiphonWireDnsMu.Unlock()
		}
		return respBuf, nil
	}
	if lastErr == nil {
		lastErr = errors.New("psiphon tunneled dns failed")
	}
	return nil, lastErr
}

func (e *Engine) resolveViaUDPResolvers(query []byte) ([]byte, error) {
	list := append([]string(nil), e.profile.Resolvers...)
	qDom := extractDNSQueryDomain(query)
	if e.profile.AiUnlockEnabled && isAiUnlockDomain(qDom) && strings.TrimSpace(e.profile.AiUnlockDns) != "" {
		aIPs, _ := parseCustomDnsSpec(e.profile.AiUnlockDns)
		list = appendUniqueStrings(aIPs, list)
	} else if e.profile.CustomDnsEnabled && strings.TrimSpace(e.profile.CustomDns) != "" {
		cIPs, _ := parseCustomDnsSpec(e.profile.CustomDns)
		list = appendUniqueStrings(cIPs, list)
	}
	if len(list) == 0 {
		return nil, errors.New("no configured resolvers")
	}
	var lastErr error
	for _, r := range list {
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
	qDom := extractDNSQueryDomain(query)
	var customDoHs []string
	if e.profile.AiUnlockEnabled && isAiUnlockDomain(qDom) && strings.TrimSpace(e.profile.AiUnlockDns) != "" {
		_, customDoHs = parseCustomDnsSpec(e.profile.AiUnlockDns)
	} else if e.profile.CustomDnsEnabled && strings.TrimSpace(e.profile.CustomDns) != "" {
		_, customDoHs = parseCustomDnsSpec(e.profile.CustomDns)
	}
	if len(customDoHs) > 0 {
		endpoints = appendUniqueStrings(customDoHs, endpoints)
	}
	var lastErr error
	for _, endpoint := range endpoints {
		req, err := http.NewRequest("POST", endpoint, bytes.NewReader(query))
		if err != nil {
			lastErr = err
			continue
		}
		if endpoint == "https://188.114.97.3/dns-query" || endpoint == "https://162.159.198.1/dns-query" || endpoint == "https://1.0.0.1/dns-query" {
			req.Host = "cloudflare-dns.com"
		} else if parsedURL, uErr := url.Parse(endpoint); uErr == nil && parsedURL.Host != "" {
			req.Host = parsedURL.Host
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := e.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && readErr == nil && len(body) > 0 && !dnsWireHasSinkholeIP(body) {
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
func (w *wsNetConn) SetDeadline(t time.Time) error      { return w.ws.UnderlyingConn().SetDeadline(t) }
func (w *wsNetConn) SetReadDeadline(t time.Time) error  { return w.ws.SetReadDeadline(t) }
func (w *wsNetConn) SetWriteDeadline(t time.Time) error { return w.ws.SetWriteDeadline(t) }

var adDomainsSuffixes = []string{
	"doubleclick.net",
	"googlesyndication.com",
	"googleadservices.com",
	"adservice.google.com",
	"app-measurement.com",
	"analytics.google.com",
	"adnxs.com",
	"adsrvr.org",
	"advertising.com",
	"taboola.com",
	"outbrain.com",
	"criteo.com",
	"pubmatic.com",
	"rubiconproject.com",
	"openx.net",
	"applovin.com",
	"unityads.unity3d.com",
	"inmobi.com",
	"vungle.com",
	"ironsrc.com",
	"chartboost.com",
	"adjust.com",
	"appsflyer.com",
	"flurry.com",
	"scorecardresearch.com",
	"quantserve.com",
	"mc.yandex.ru",
	"an.facebook.com",
	"ads.facebook.com",
	"ads-twitter.com",
	"ads.tiktok.com",
	"analytics.tiktok.com",
	"yektanet.com",
	"tapsell.ir",
	"adivery.com",
	"sanjagh.com",
	"mediaad.org",
	"anetwork.ir",
	"sabavision.com",
	"clickyab.com",
}

func isAdDomain(host string) bool {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if clean == "" {
		return false
	}
	for _, suf := range adDomainsSuffixes {
		if clean == suf || strings.HasSuffix(clean, "."+suf) {
			return true
		}
	}
	return false
}

func extractDNSQueryDomain(query []byte) string {
	if len(query) <= 12 {
		return ""
	}
	off := 12
	var labels []string
	for off < len(query) {
		l := int(query[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || off+l > len(query) {
			return ""
		}
		labels = append(labels, string(query[off:off+l]))
		off += l
	}
	return strings.ToLower(strings.Join(labels, "."))
}

func buildDNSNXDomainResponse(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	off := 12
	for off < len(query) {
		l := int(query[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || off+l > len(query) {
			return nil
		}
		off += l
	}
	if off+4 > len(query) {
		return nil
	}
	endQ := off + 4
	resp := make([]byte, endQ)
	copy(resp, query[:endQ])
	resp[2] = (query[2] & 0x01) | 0x80 // QR=1, preserve RD
	resp[3] = 0x83                      // RA=1, RCODE=3 (NXDOMAIN)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func (e *Engine) resolveDomesticDirectDNS(query []byte) ([]byte, error) {
	if len(query) <= 12 {
		return nil, errors.New("invalid dns query")
	}
	candidates := make([]string, 0, 8)
	seen := make(map[string]bool)
	addCand := func(ipStr string) {
		clean := strings.TrimSpace(ipStr)
		if clean == "" || seen[clean] {
			return
		}
		if clean == "1.1.1.1" || clean == "1.0.0.1" || clean == "8.8.8.8" || clean == "8.8.4.4" || clean == "9.9.9.9" {
			return
		}
		seen[clean] = true
		candidates = append(candidates, clean)
	}
	for _, r := range e.profile.Resolvers {
		addCand(r)
	}
	for _, irDns := range []string{"178.22.122.100", "185.51.200.2", "10.202.10.202", "217.218.155.155", "217.218.127.127"} {
		addCand(irDns)
	}
	var lastErr error
	for _, r := range candidates {
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(r, "53"))
		if err != nil {
			lastErr = err
			continue
		}
		c, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(1800 * time.Millisecond))
		_, err = c.Write(query)
		if err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		rbuf := make([]byte, 4096)
		rn, err := c.Read(rbuf)
		_ = c.Close()
		if err == nil && rn > 12 {
			return rbuf[:rn], nil
		}
		lastErr = err
	}
	return nil, lastErr
}

type socksClientConn struct {
	net.Conn
	preBuf     []byte
	preReplied bool
}

func (s *socksClientConn) Read(p []byte) (int, error) {
	if len(s.preBuf) > 0 {
		n := copy(p, s.preBuf)
		s.preBuf = s.preBuf[n:]
		return n, nil
	}
	return s.Conn.Read(p)
}

func replySocks5Outcome(conn net.Conn, rep byte) {
	if conn == nil {
		return
	}
	if sc, ok := conn.(*socksClientConn); ok && sc.preReplied {
		if rep != 0x00 {
			_ = sc.Conn.Close()
		}
		return
	}
	_, _ = conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func flushPeekedToRemote(conn net.Conn, remote io.Writer) error {
	if conn == nil || remote == nil {
		return nil
	}
	sc, ok := conn.(*socksClientConn)
	if !ok || len(sc.preBuf) == 0 {
		return nil
	}
	data := sc.preBuf
	sc.preBuf = nil
	for len(data) > 0 {
		n, err := remote.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func extractTLSClientHelloSNI(data []byte) string {
	if len(data) < 43 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	end := 5 + recLen
	if end > len(data) {
		end = len(data)
	}
	pos := 5
	if pos+4 > end || data[pos] != 0x01 { // ClientHello
		return ""
	}
	pos += 4
	if pos+2+32+1 > end {
		return ""
	}
	pos += 2 + 32 // version + random
	sessLen := int(data[pos])
	pos += 1 + sessLen
	if pos+2 > end {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > end {
		return ""
	}
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > end {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > end {
		extEnd = end
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0 && extLen >= 5 {
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			p := pos + 2
			limit := p + listLen
			if limit > pos+extLen {
				limit = pos + extLen
			}
			for p+3 <= limit {
				nameType := data[p]
				nameLen := int(binary.BigEndian.Uint16(data[p+1 : p+3]))
				p += 3
				if p+nameLen > limit {
					break
				}
				if nameType == 0 && nameLen > 0 {
					return strings.ToLower(strings.TrimSpace(string(data[p : p+nameLen])))
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

func extractHTTPHostHeader(data []byte) string {
	s := string(data)
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if len(trimmed) > 5 && strings.EqualFold(trimmed[:5], "host:") {
			val := strings.TrimSpace(trimmed[5:])
			if idx := strings.IndexByte(val, ':'); idx > 0 {
				val = val[:idx]
			}
			return strings.ToLower(strings.TrimSpace(val))
		}
	}
	return ""
}

func extractInitialHostFromPayload(data []byte) string {
	if sni := extractTLSClientHelloSNI(data); sni != "" {
		return sni
	}
	return extractHTTPHostHeader(data)
}

var defaultAiUnlockDomains = []string{
	"openai.com",
	"chatgpt.com",
	"oaistatic.com",
	"oaiusercontent.com",
	"sora.com",
	"anthropic.com",
	"claude.ai",
	"claude.com",
	"gemini.google.com",
	"aistudio.google.com",
	"generativelanguage.googleapis.com",
	"makersuite.google.com",
	"alkalimakersuite-pa.clients6.google.com",
	"notebooklm.google.com",
	"ai.google.dev",
	"deepmind.google",
	"perplexity.ai",
	"x.ai",
	"grok.com",
	"copilot.microsoft.com",
	"poe.com",
	"mistral.ai",
	"deepseek.com",
	"huggingface.co",
	"cursor.sh",
	"cursor.com",
	"midjourney.com",
	"cohere.com",
	"meta.ai",
	"openrouter.ai",
}

func isAiUnlockDomain(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, d := range defaultAiUnlockDomains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

func parseCustomDnsSpec(raw string) (ips []string, dohURLs []string) {
	seenIP := make(map[string]bool)
	seenDoH := make(map[string]bool)
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	})
	for _, tok := range tokens {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		lt := strings.ToLower(t)
		if strings.HasPrefix(lt, "https://") {
			if u, err := url.Parse(t); err == nil && u.Host != "" && !seenDoH[t] {
				seenDoH[t] = true
				dohURLs = append(dohURLs, t)
			}
			continue
		}
		clean := t
		if strings.HasPrefix(lt, "udp://") || strings.HasPrefix(lt, "tcp://") {
			clean = t[6:]
		}
		if host, _, err := net.SplitHostPort(clean); err == nil {
			clean = host
		}
		clean = strings.Trim(clean, "[]")
		if ip := net.ParseIP(clean); ip != nil {
			norm := ip.String()
			if !seenIP[norm] {
				seenIP[norm] = true
				ips = append(ips, norm)
			}
		}
	}
	return ips, dohURLs
}

func (e *Engine) preferredCustomDnsIPsForQuery(query []byte) (ips []string, hasCustomOnlyDoH bool) {
	qDom := extractDNSQueryDomain(query)
	if e.profile.AiUnlockEnabled && isAiUnlockDomain(qDom) && strings.TrimSpace(e.profile.AiUnlockDns) != "" {
		aIPs, aDoHs := parseCustomDnsSpec(e.profile.AiUnlockDns)
		if len(aIPs) > 0 {
			return aIPs, false
		}
		if len(aDoHs) > 0 {
			return nil, true
		}
	}
	if e.profile.CustomDnsEnabled && strings.TrimSpace(e.profile.CustomDns) != "" {
		cIPs, cDoHs := parseCustomDnsSpec(e.profile.CustomDns)
		if len(cIPs) > 0 {
			return cIPs, false
		}
		if len(cDoHs) > 0 {
			return nil, true
		}
	}
	return nil, false
}

func appendUniqueStrings(primary, fallback []string) []string {
	out := make([]string, 0, len(primary)+len(fallback))
	seen := make(map[string]bool, len(primary)+len(fallback))
	for _, s := range primary {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range fallback {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

var defaultIranianDirectDomains = []string{
	".ir",
	"aparat.com",
	"digikala.com",
	"digistyle.com",
	"digipay.ir",
	"mydigipay.com",
	"torob.com",
	"emalls.ir",
	"telewebion.com",
	"filimo.com",
	"namava.ir",
	"filmnet.ir",
	"rubika.ir",
	"eitaa.com",
	"bale.ai",
	"gap.im",
	"igap.net",
	"neshan.org",
	"zarinpal.com",
	"zibal.ir",
	"idpay.ir",
	"pay.ir",
	"behpardakht.com",
	"samanpr.com",
	"blubank.com",
	"fardapay.com",
	"arvancloud.com",
	"varzesh3.com",
	"tarafdari.com",
	"tamasha.com",
	"sheypoor.com",
	"basalam.com",
	"alibaba.ir",
	"mrbilit.com",
	"flytoday.ir",
	"snapp.market",
	"yasdl.com",
	"downloadha.com",
	"par30games.net",
	"zoomit.ir",
	"digiato.com",
}

// Verified Iranian RIPE/MCI/Irancell/TCI/Shatel/Asiatech/ParsOnline/Arvan/IPM IPv4 prefixes.
// Explicitly excludes all Telegram DCs (91.108.*, 149.154.*, 95.161.64/20, 185.76.151/24) and Cloudflare/Google ranges.
var iranianDirectCIDRStrings = []string{
	"2.176.0.0/12",
	"5.22.0.0/16",
	"5.52.0.0/14",
	"5.74.0.0/15",
	"5.112.0.0/12",
	"5.144.0.0/15",
	"5.160.0.0/16",
	"5.200.0.0/14",
	"31.2.128.0/17",
	"31.14.80.0/20",
	"31.24.200.0/21",
	"31.47.32.0/19",
	"31.56.0.0/14",
	"37.98.0.0/16",
	"37.137.0.0/16",
	"37.156.0.0/14",
	"37.255.0.0/16",
	"46.100.0.0/16",
	"46.209.0.0/16",
	"46.224.0.0/14",
	"78.38.0.0/15",
	"79.127.0.0/16",
	"79.132.192.0/18",
	"79.175.128.0/17",
	"80.191.0.0/16",
	"81.12.0.0/16",
	"85.15.0.0/16",
	"85.133.128.0/17",
	"85.185.0.0/16",
	"87.107.0.0/16",
	"89.165.0.0/16",
	"91.92.184.0/21",
	"91.98.0.0/15",
	"91.251.0.0/16",
	"94.182.0.0/15",
	"95.38.0.0/16",
	"95.80.128.0/17",
	"109.122.192.0/18",
	"109.162.128.0/17",
	"151.232.0.0/13",
	"178.131.0.0/16",
	"185.4.28.0/22",
	"185.10.72.0/22",
	"185.55.224.0/22",
	"185.79.156.0/22",
	"185.81.96.0/22",
	"185.94.96.0/22",
	"185.105.100.0/22",
	"185.110.188.0/22",
	"185.120.220.0/22",
	"185.143.232.0/22",
	"185.166.104.0/22",
	"185.206.92.0/22",
	"185.211.88.0/22",
	"185.231.180.0/22",
	"194.225.0.0/16",
	"213.233.160.0/19",
	"217.218.0.0/15",
}

var (
	iranianCIDROnce sync.Once
	iranianCIDRNets []netip.Prefix

	domesticIPCacheMu sync.RWMutex
	domesticIPCache   = make(map[string]int64)
)

func initIranianCIDRNets() {
	iranianCIDROnce.Do(func() {
		nets := make([]netip.Prefix, 0, len(iranianDirectCIDRStrings))
		for _, cidr := range iranianDirectCIDRStrings {
			if p, err := netip.ParsePrefix(cidr); err == nil {
				nets = append(nets, p)
			}
		}
		iranianCIDRNets = nets
	})
}

func isIranianStaticPrefix(ipStr string) bool {
	initIranianCIDRNets()
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range iranianCIDRNets {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func cacheDomesticIP(ipStr string) {
	clean := strings.TrimSpace(ipStr)
	if clean == "" || net.ParseIP(clean) == nil {
		return
	}
	exp := time.Now().Add(30 * time.Minute).UnixNano()
	domesticIPCacheMu.Lock()
	if len(domesticIPCache) > 2048 {
		now := time.Now().UnixNano()
		for k, v := range domesticIPCache {
			if v <= now {
				delete(domesticIPCache, k)
			}
		}
		if len(domesticIPCache) > 2048 {
			domesticIPCache = make(map[string]int64)
		}
	}
	domesticIPCache[clean] = exp
	domesticIPCacheMu.Unlock()
}

func isDomesticTargetIP(ipStr string) bool {
	clean := strings.TrimSpace(ipStr)
	if clean == "" || net.ParseIP(clean) == nil {
		return false
	}
	if isIranianStaticPrefix(clean) {
		return true
	}
	domesticIPCacheMu.RLock()
	exp, ok := domesticIPCache[clean]
	domesticIPCacheMu.RUnlock()
	return ok && time.Now().UnixNano() < exp
}

func isDomesticDomain(host string, suffixes []string) bool {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if lower == "" {
		return false
	}
	if net.ParseIP(lower) != nil {
		return isDomesticTargetIP(lower)
	}
	matchesSuffix := func(s string) bool {
		sLower := strings.ToLower(strings.TrimSpace(s))
		if sLower == "" {
			return false
		}
		if strings.HasPrefix(sLower, ".") {
			return strings.HasSuffix(lower, sLower) || lower == strings.TrimPrefix(sLower, ".")
		}
		return lower == sLower || strings.HasSuffix(lower, "."+sLower)
	}
	for _, s := range suffixes {
		if matchesSuffix(s) {
			return true
		}
	}
	for _, s := range defaultIranianDirectDomains {
		if matchesSuffix(s) {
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
