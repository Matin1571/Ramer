module github.com/ramer-net/ramer-core

go 1.26.3

require (
	github.com/Psiphon-Labs/psiphon-tunnel-core v1.0.11-0.20261126215730-97c7eb11de4e
	github.com/getlantern/soar v0.2.6
	github.com/gorilla/websocket v1.5.3
	github.com/net2share/vaydns v0.2.8
	github.com/quic-go/quic-go v0.63.0
	github.com/refraction-networking/utls v1.8.2
	github.com/xjasonlyu/tun2socks/v2 v2.7.0
	github.com/xtls/xray-core v1.260327.1-0.20260728075948-5ca6f4b7d4dc
	golang.org/x/crypto v0.58.0
	golang.org/x/net v0.62.0
	golang.zx2c4.com/wireguard v0.0.0-20260522210424-ecfc5a8d5446
)

require (
	github.com/Psiphon-Labs/psiphon-tls v0.0.0-20261019151451-3e697502354d // indirect
	github.com/vishvananda/netlink v1.3.1 // indirect
)

replace github.com/tailscale/netlink => ./replace/tailscale-netlink

replace github.com/xtaci/kcp-go/v5 => github.com/net2share/kcp-go/v5 v5.0.0-20260325165956-416ba9d3856d
