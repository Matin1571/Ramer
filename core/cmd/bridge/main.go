package main

import (
	"crypto/cipher"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ramer-net/ramer-core/transport"
)

func isBlockedLocalIP(host string) bool {
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return true
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			return true
		}
	}
	return false
}

func handleRelayConn(conn net.Conn, aead cipher.AEAD) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	frameLen := int(binary.BigEndian.Uint16(hdr[:]))
	if frameLen <= 0 || frameLen > 2048 {
		return
	}
	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(conn, frame); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	targetBytes, err := transport.UnsealPacket(aead, frame)
	if err != nil {
		return
	}
	targetAddr := string(targetBytes)
	host, _, err := net.SplitHostPort(targetAddr)
	if err != nil || isBlockedLocalIP(host) {
		return // SSRF protection: block private/loopback targets
	}

	upstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()

	go func() { _, _ = io.Copy(upstream, conn) }()
	_, _ = io.Copy(conn, upstream)
}

func main() {
	listenAddr := flag.String("listen", ":8443", "Bridge listen address")
	secret := flag.String("secret", "ramer-default-session-key", "Shared E2E secret")
	flag.Parse()

	aead, err := transport.DeriveAEAD(*secret)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bridge listen failed:", err)
		os.Exit(1)
	}
	defer ln.Close()
	fmt.Println("Ramer Safe Relay Bridge listening on", *listenAddr)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleRelayConn(conn, aead)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}
