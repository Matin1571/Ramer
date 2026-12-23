package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	firefoxOAuthClientID      = "5882386c6d801776"
	firefoxOAuthAuthURL       = "https://accounts.firefox.com/authorization"
	firefoxOAuthTokenURL      = "https://api.accounts.firefox.com/v1/oauth/token"
	firefoxOAuthScope         = "profile https://identity.mozilla.com/apps/vpn"
	firefoxOAuthRedirectURI   = "https://accounts.firefox.com/oauth/success/5882386c6d801776"
	firefoxGuardianBaseURL    = "https://vpn.mozilla.org"
	firefoxDefaultProxyPort   = "2499"
	firefoxDefaultEdgeSuffix  = ".m1.fastly-masque.net"
	firefoxDefaultAutoProxy   = "proxy.m1.fastly-masque.net"
	firefoxDefaultUserAgent   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0"
	firefoxTokenRefreshMargin = 45 * time.Second
)

// firefoxLocationEndpoints maps supported ISO 3166-1 alpha-2 country codes to Fastly MASQUE proxy PoP prefixes.
var firefoxLocationEndpoints = map[string]string{
	"us": "us.m1.fastly-masque.net",
	"gb": "gb.m1.fastly-masque.net",
	"uk": "gb.m1.fastly-masque.net",
	"de": "de.m1.fastly-masque.net",
	"fr": "fr.m1.fastly-masque.net",
	"ca": "ca.m1.fastly-masque.net",
	"nl": "nl.m1.fastly-masque.net",
	"ch": "ch.m1.fastly-masque.net",
	"at": "at.m1.fastly-masque.net",
	"se": "se.m1.fastly-masque.net",
	"no": "no.m1.fastly-masque.net",
	"fi": "fi.m1.fastly-masque.net",
	"dk": "dk.m1.fastly-masque.net",
	"es": "es.m1.fastly-masque.net",
	"it": "it.m1.fastly-masque.net",
	"pt": "pt.m1.fastly-masque.net",
	"ie": "ie.m1.fastly-masque.net",
	"be": "be.m1.fastly-masque.net",
	"pl": "pl.m1.fastly-masque.net",
	"cz": "cz.m1.fastly-masque.net",
	"ro": "ro.m1.fastly-masque.net",
	"bg": "bg.m1.fastly-masque.net",
	"gr": "gr.m1.fastly-masque.net",
	"tr": "tr.m1.fastly-masque.net",
	"ua": "ua.m1.fastly-masque.net",
	"jp": "jp.m1.fastly-masque.net",
	"sg": "sg.m1.fastly-masque.net",
	"hk": "hk.m1.fastly-masque.net",
	"tw": "tw.m1.fastly-masque.net",
	"kr": "kr.m1.fastly-masque.net",
	"in": "in.m1.fastly-masque.net",
	"au": "au.m1.fastly-masque.net",
	"nz": "nz.m1.fastly-masque.net",
	"br": "br.m1.fastly-masque.net",
	"ar": "ar.m1.fastly-masque.net",
	"cl": "cl.m1.fastly-masque.net",
	"mx": "mx.m1.fastly-masque.net",
	"za": "za.m1.fastly-masque.net",
}

func isFirefoxMode(mode string) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "firefox" || m == "ff" || m == "fpn" || m == "firefox-vpn"
}

func normalizeFirefoxRegion(region string) string {
	r := strings.ToLower(strings.TrimSpace(region))
	if r == "" || r == "auto" {
		return "auto"
	}
	if r == "uk" {
		return "gb"
	}
	if len(r) == 2 {
		if _, ok := firefoxLocationEndpoints[r]; ok {
			return r
		}
	}
	return "auto"
}

func firefoxProxyHostForRegion(region, customHost string) string {
	custom := strings.TrimSpace(customHost)
	if custom != "" {
		custom = strings.TrimPrefix(strings.TrimPrefix(custom, "https://"), "http://")
		custom = strings.TrimRight(custom, "/")
		if _, _, err := net.SplitHostPort(custom); err == nil {
			return custom
		}
		return net.JoinHostPort(custom, firefoxDefaultProxyPort)
	}
	norm := normalizeFirefoxRegion(region)
	if host, ok := firefoxLocationEndpoints[norm]; ok {
		return net.JoinHostPort(host, firefoxDefaultProxyPort)
	}
	return net.JoinHostPort(firefoxDefaultAutoProxy, firefoxDefaultProxyPort)
}

func parseFirefoxTokenCandidates(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	}) {
		tok := strings.TrimSpace(part)
		tok = strings.TrimPrefix(tok, "Bearer ")
		tok = strings.TrimPrefix(tok, "bearer ")
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out
}

func buildFirefoxOAuthPKCEURL(codeChallenge, state string) string {
	q := url.Values{}
	q.Set("client_id", firefoxOAuthClientID)
	q.Set("scope", firefoxOAuthScope)
	q.Set("response_type", "code")
	q.Set("access_type", "offline")
	q.Set("redirect_uri", firefoxOAuthRedirectURI)
	q.Set("code_challenge_method", "S256")
	q.Set("code_challenge", strings.TrimSpace(codeChallenge))
	q.Set("state", strings.TrimSpace(state))
	return firefoxOAuthAuthURL + "?" + q.Encode()
}

func generateFirefoxPKCEPair() (verifier, challenge, state string, err error) {
	vBytes := make([]byte, 32)
	if _, err = rand.Read(vBytes); err != nil {
		return "", "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(vBytes)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])

	sBytes := make([]byte, 16)
	if _, err = rand.Read(sBytes); err != nil {
		return "", "", "", err
	}
	state = base64.RawURLEncoding.EncodeToString(sBytes)
	return verifier, challenge, state, nil
}

func isLikelyJWT(tok string) bool {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	return len(parts) == 3 && len(parts[0]) >= 8 && len(parts[1]) >= 8 && len(parts[2]) >= 8
}

func parseJWTExpiry(tok string) time.Time {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0)
}

type firefoxSession struct {
	mu            sync.RWMutex
	proxyAddr     string
	proxyHost     string
	transportMode string // "h2" | "h1"
	region        string
	jwt           string
	jwtExpiry     time.Time
	accessTokens  []string
	refreshToken  string
	tokenIdx      int
	dialUpstream  func(ctx context.Context, network, addr string) (net.Conn, error)
	h2Client      *http.Client
	h2Transport   *http2.Transport
	stopCh        chan struct{}
	closed        atomic.Bool
}

func (s *firefoxSession) currentJWT() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.jwt
}

func (s *firefoxSession) setJWT(tok string, exp time.Time) {
	s.mu.Lock()
	s.jwt = strings.TrimSpace(tok)
	s.jwtExpiry = exp
	s.mu.Unlock()
}

func (s *firefoxSession) close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	close(s.stopCh)
	s.mu.Lock()
	h2Tr := s.h2Transport
	s.h2Transport = nil
	s.h2Client = nil
	s.mu.Unlock()
	if h2Tr != nil {
		h2Tr.CloseIdleConnections()
	}
}

func (s *firefoxSession) buildHTTPClient(timeout time.Duration) *http.Client {
	dial := s.dialUpstream
	if dial == nil {
		d := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 25 * time.Second}
		dial = d.DialContext
	}
	tr := &http.Transport{
		DialContext: dial,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		IdleConnTimeout: 30 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func (s *firefoxSession) ensureH2Client() *http.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.h2Client != nil {
		return s.h2Client
	}
	dial := s.dialUpstream
	if dial == nil {
		d := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 25 * time.Second}
		dial = d.DialContext
	}
	sniHost := s.proxyHost
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			raw, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(raw, &tls.Config{
				ServerName: sniHost,
				MinVersion: tls.VersionTLS12,
				NextProtos: []string{"h2"},
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return tlsConn, nil
		},
		ReadIdleTimeout: 30 * time.Second,
		PingTimeout:     10 * time.Second,
	}
	s.h2Transport = tr
	s.h2Client = &http.Client{Transport: tr}
	return s.h2Client
}

func (s *firefoxSession) refreshOAuthAccessToken(ctx context.Context) (string, error) {
	s.mu.RLock()
	rt := strings.TrimSpace(s.refreshToken)
	s.mu.RUnlock()
	if rt == "" {
		return "", errors.New("missing refresh token")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", firefoxOAuthClientID)
	form.Set("refresh_token", rt)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, firefoxOAuthTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)

	resp, err := s.buildHTTPClient(15 * time.Second).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("fxa token refresh http %d", resp.StatusCode)
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return "", errors.New("empty access_token from fxa")
	}
	s.mu.Lock()
	if strings.TrimSpace(out.RefreshToken) != "" {
		s.refreshToken = strings.TrimSpace(out.RefreshToken)
	}
	s.mu.Unlock()
	return strings.TrimSpace(out.AccessToken), nil
}

func (s *firefoxSession) activateAndFetchJWT(ctx context.Context, bearer string) (string, time.Time, int, error) {
	cli := s.buildHTTPClient(15 * time.Second)
	authHeader := "Bearer " + strings.TrimSpace(bearer)

	// 1) Activate entitlement (best-effort; some already-activated accounts return 200/201/204/409).
	actReq, err := http.NewRequestWithContext(ctx, http.MethodPost, firefoxGuardianBaseURL+"/api/v1/fpn/activate", bytes.NewReader([]byte("{}")))
	if err == nil {
		actReq.Header.Set("Authorization", authHeader)
		actReq.Header.Set("Content-Type", "application/json")
		actReq.Header.Set("User-Agent", firefoxDefaultUserAgent)
		if actResp, actErr := cli.Do(actReq); actErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(actResp.Body, 4096))
			_ = actResp.Body.Close()
			if actResp.StatusCode == http.StatusUnauthorized || actResp.StatusCode == http.StatusForbidden || actResp.StatusCode == http.StatusUnavailableForLegalReasons {
				return "", time.Time{}, actResp.StatusCode, fmt.Errorf("guardian activate http %d", actResp.StatusCode)
			}
		}
	}

	// 2) Fetch short-lived ProxyPass JWT token.
	tokReq, err := http.NewRequestWithContext(ctx, http.MethodGet, firefoxGuardianBaseURL+"/api/v1/fpn/token", nil)
	if err != nil {
		return "", time.Time{}, 0, err
	}
	tokReq.Header.Set("Authorization", authHeader)
	tokReq.Header.Set("Accept", "application/json")
	tokReq.Header.Set("User-Agent", firefoxDefaultUserAgent)

	resp, err := cli.Do(tokReq)
	if err != nil {
		return "", time.Time{}, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", time.Time{}, resp.StatusCode, fmt.Errorf("guardian token http %d", resp.StatusCode)
	}
	var parsed struct {
		Token string `json:"token"`
		Exp   int64  `json:"exp"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		rawStr := strings.TrimSpace(string(body))
		if isLikelyJWT(rawStr) {
			return rawStr, parseJWTExpiry(rawStr), resp.StatusCode, nil
		}
		return "", time.Time{}, resp.StatusCode, err
	}
	tok := strings.TrimSpace(parsed.Token)
	if tok == "" {
		return "", time.Time{}, resp.StatusCode, errors.New("empty proxypass jwt")
	}
	exp := parseJWTExpiry(tok)
	if exp.IsZero() && parsed.Exp > 0 {
		exp = time.Unix(parsed.Exp, 0)
	}
	if exp.IsZero() {
		exp = time.Now().Add(15 * time.Minute)
	}
	return tok, exp, resp.StatusCode, nil
}

func (s *firefoxSession) acquireValidJWT(ctx context.Context) (string, error) {
	s.mu.RLock()
	candidates := append([]string(nil), s.accessTokens...)
	startIdx := s.tokenIdx
	hasRefresh := strings.TrimSpace(s.refreshToken) != ""
	s.mu.RUnlock()

	var lastStatus int
	var lastErr error

	// Try access tokens with rotation.
	for i := 0; i < len(candidates); i++ {
		idx := (startIdx + i) % len(candidates)
		tok := candidates[idx]
		if isLikelyJWT(tok) {
			exp := parseJWTExpiry(tok)
			if exp.IsZero() || time.Until(exp) > 10*time.Second {
				s.mu.Lock()
				s.tokenIdx = idx
				s.mu.Unlock()
				if exp.IsZero() {
					exp = time.Now().Add(15 * time.Minute)
				}
				s.setJWT(tok, exp)
				return tok, nil
			}
		}
		jwt, exp, code, err := s.activateAndFetchJWT(ctx, tok)
		if err == nil && jwt != "" {
			s.mu.Lock()
			s.tokenIdx = idx
			s.mu.Unlock()
			s.setJWT(jwt, exp)
			return jwt, nil
		}
		lastStatus = code
		lastErr = err
	}

	// Fall back to FxA refresh token exchange.
	if hasRefresh {
		accessTok, err := s.refreshOAuthAccessToken(ctx)
		if err == nil && accessTok != "" {
			jwt, exp, code, gErr := s.activateAndFetchJWT(ctx, accessTok)
			if gErr == nil && jwt != "" {
				s.setJWT(jwt, exp)
				return jwt, nil
			}
			lastStatus = code
			lastErr = gErr
		} else if err != nil {
			lastErr = err
		}
	}

	switch lastStatus {
	case http.StatusUnauthorized:
		return "", errors.New("توکن حساب Firefox نامعتبر یا منقضی شده است؛ لطفاً توکن جدید وارد کنید.")
	case http.StatusForbidden:
		return "", errors.New("حساب Firefox فعلی مجوز سرویس IP Protection را ندارد (HTTP 403).")
	case http.StatusUnavailableForLegalReasons:
		return "", errors.New("دسترسی مستقیم به سرور Mozilla محدود شده است (HTTP 451)؛ گزینه «عبور از مسیر کمکی Aether» را فعال کنید.")
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("هیچ توکن معتبری برای Firefox VPN تنظیم نشده است.")
}

func (s *firefoxSession) dialConnectStream(ctx context.Context, targetAddr string) (io.ReadWriteCloser, error) {
	jwt := s.currentJWT()
	if jwt == "" {
		return nil, errors.New("firefox proxypass token missing")
	}
	if s.transportMode != "h1" {
		if rw, err := s.dialH2Connect(ctx, targetAddr, jwt); err == nil {
			return rw, nil
		}
	}
	return s.dialH1Connect(ctx, targetAddr, jwt)
}

type firefoxPipeConn struct {
	reader io.ReadCloser
	writer io.WriteCloser
	once   sync.Once
}

func (p *firefoxPipeConn) Read(b []byte) (int, error)  { return p.reader.Read(b) }
func (p *firefoxPipeConn) Write(b []byte) (int, error) { return p.writer.Write(b) }
func (p *firefoxPipeConn) Close() error {
	var err error
	p.once.Do(func() {
		if p.writer != nil {
			_ = p.writer.Close()
		}
		if p.reader != nil {
			err = p.reader.Close()
		}
	})
	return err
}

func (s *firefoxSession) dialH2Connect(ctx context.Context, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	pr, pw := io.Pipe()
	req := &http.Request{
		Method: http.MethodConnect,
		URL: &url.URL{
			Scheme: "https",
			Host:   s.proxyAddr,
			Opaque: targetAddr,
		},
		Host:   targetAddr,
		Header: make(http.Header),
		Body:   pr,
	}
	req.Header.Set("Proxy-Authorization", "Bearer "+jwt)
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)
	req = req.WithContext(ctx)

	cli := s.ensureH2Client()
	resp, err := cli.Do(req)
	if err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("firefox h2 connect status %d", resp.StatusCode)
	}
	return &firefoxPipeConn{reader: resp.Body, writer: pw}, nil
}

type firefoxBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *firefoxBufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (s *firefoxSession) dialH1Connect(ctx context.Context, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	dial := s.dialUpstream
	if dial == nil {
		d := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 25 * time.Second}
		dial = d.DialContext
	}
	raw, err := dial(ctx, "tcp", s.proxyAddr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName: s.proxyHost,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	reqStr := fmt.Sprintf(
		"CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\nUser-Agent: %s\r\nProxy-Connection: keep-alive\r\n\r\n",
		targetAddr, targetAddr, jwt, firefoxDefaultUserAgent,
	)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(tlsConn, 4096)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if !strings.Contains(statusLine, " 200") {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("firefox h1 connect rejected: %s", strings.TrimSpace(statusLine))
	}
	for {
		line, lErr := br.ReadString('\n')
		if lErr != nil {
			_ = tlsConn.Close()
			return nil, lErr
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return &firefoxBufferedConn{Conn: tlsConn, r: br}, nil
}

func (e *Engine) getFirefoxSess() *firefoxSession {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.firefoxSess
}

func (e *Engine) startFirefoxSession() {
	defer func() { _ = recover() }()
	e.activeTransport.Store("در حال آماده‌سازی اتصال Firefox VPN (Fastly Proxy)...")

	region := normalizeFirefoxRegion(e.profile.FirefoxRegion)
	proxyAddr := firefoxProxyHostForRegion(region, e.profile.FirefoxProxyHost)
	proxyHost, _, err := net.SplitHostPort(proxyAddr)
	if err != nil || proxyHost == "" {
		proxyHost = firefoxDefaultAutoProxy
	}
	tMode := strings.ToLower(strings.TrimSpace(e.profile.FirefoxTransport))
	if tMode != "h1" {
		tMode = "h2"
	}

	var tokens []string
	if directJWT := strings.TrimSpace(e.profile.FirefoxProxyPassJWT); directJWT != "" {
		tokens = append(tokens, parseFirefoxTokenCandidates(directJWT)...)
	}
	if rawAccess := strings.TrimSpace(e.profile.FirefoxAccessToken); rawAccess != "" {
		tokens = append(tokens, parseFirefoxTokenCandidates(rawAccess)...)
	}
	refreshTok := strings.TrimSpace(e.profile.FirefoxRefreshToken)

	if len(tokens) == 0 && refreshTok == "" {
		e.markFailed(
			"برای اتصال به Firefox VPN، وارد کردن توکن حساب Firefox (Access/Refresh Token یا ProxyPass JWT) لازم است.",
			"نیاز به ورود حساب Firefox",
		)
		return
	}

	directDialer := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 25 * time.Second}
	var upstreamDial func(ctx context.Context, network, addr string) (net.Conn, error)
	if e.profile.isFirefoxViaAether() {
		e.activeTransport.Store("در حال برقراری مسیر کمکی Aether برای Firefox VPN...")
		if _, child, aErr := e.startAetherUpstreamForPsiphon(time.Now().Add(45 * time.Second)); aErr == nil && child != nil {
			upstreamDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if wgN := child.getActiveMciWgNet(); wgN != nil {
					return wgN.DialContext(ctx, network, addr)
				}
				return directDialer.DialContext(ctx, network, addr)
			}
		}
	}
	if upstreamDial == nil {
		upstreamDial = directDialer.DialContext
	}

	sess := &firefoxSession{
		proxyAddr:     proxyAddr,
		proxyHost:     proxyHost,
		transportMode: tMode,
		region:        region,
		accessTokens:  tokens,
		refreshToken:  refreshTok,
		dialUpstream:  upstreamDial,
		stopCh:        make(chan struct{}),
	}

	ctx, cancel := e.contextWithStopTimeout(22 * time.Second)
	jwt, aErr := sess.acquireValidJWT(ctx)
	cancel()
	if aErr != nil || jwt == "" {
		sess.close()
		msg := "دریافت مجوز اتصال از Mozilla Guardian ناموفق بود."
		if aErr != nil {
			msg = aErr.Error()
		}
		e.markFailed(msg, "خطای احراز هویت Firefox")
		return
	}

	if !e.running.Load() || e.stopping.Load() {
		sess.close()
		return
	}

	e.activeTransport.Store(fmt.Sprintf("در حال آزمایش تونل Fastly (%s · %s)...", strings.ToUpper(region), strings.ToUpper(tMode)))
	probeCtx, probeCancel := e.contextWithStopTimeout(15 * time.Second)
	probeConn, pErr := sess.dialConnectStream(probeCtx, "1.1.1.1:443")
	probeCancel()
	if pErr != nil {
		sess.close()
		e.markFailed("اتصال به سرور Fastly Proxy ناموفق بود: "+pErr.Error(), "خطای اتصال Fastly")
		return
	}
	_ = probeConn.Close()

	e.mu.Lock()
	if !e.running.Load() || e.stopping.Load() {
		e.mu.Unlock()
		sess.close()
		return
	}
	e.firefoxSess = sess
	e.mu.Unlock()

	e.proxyReady.Store(true)
	e.connectState.Store("connected")
	e.activeTransport.Store(fmt.Sprintf("Firefox VPN متصل (%s · %s)", strings.ToUpper(region), strings.ToUpper(tMode)))
	e.lastError.Store("")
	if region != "auto" {
		e.activeCountry.Store(strings.ToUpper(region))
	}
	e.triggerCountryProbeAsync()
	go e.runFirefoxTokenRefresher(sess)
}

func (e *Engine) runFirefoxTokenRefresher(sess *firefoxSession) {
	defer func() { _ = recover() }()
	for {
		sess.mu.RLock()
		exp := sess.jwtExpiry
		sess.mu.RUnlock()

		wait := 8 * time.Minute
		if !exp.IsZero() {
			rem := time.Until(exp) - firefoxTokenRefreshMargin
			if rem < 20*time.Second {
				rem = 20 * time.Second
			}
			if rem < wait {
				wait = rem
			}
		}
		select {
		case <-e.stopCh:
			return
		case <-sess.stopCh:
			return
		case <-time.After(wait):
			if !e.running.Load() || e.stopping.Load() {
				return
			}
			ctx, cancel := e.contextWithStopTimeout(18 * time.Second)
			_, _ = sess.acquireValidJWT(ctx)
			cancel()
		}
	}
}

func (e *Engine) handleFirefoxStream(clientConn net.Conn, targetAddr string) {
	sess := e.getFirefoxSess()
	if sess == nil || !e.proxyReady.Load() {
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	ctx, cancel := e.contextWithStopTimeout(15 * time.Second)
	remote, err := sess.dialConnectStream(ctx, targetAddr)
	cancel()
	if err != nil {
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	defer remote.Close()
	replySocks5Outcome(clientConn, 0x00)
	e.pipeBidirectional(clientConn, remote)
}

func (e *Engine) resolveFirefoxTunneledDNS(query []byte) ([]byte, error) {
	sess := e.getFirefoxSess()
	if sess == nil || !e.proxyReady.Load() {
		return nil, errors.New("firefox session not ready")
	}
	ctx, cancel := e.contextWithStopTimeout(6 * time.Second)
	defer cancel()
	rw, err := sess.dialConnectStream(ctx, "1.1.1.1:443")
	if err != nil {
		return nil, err
	}
	defer rw.Close()

	tlsConn := tls.Client(&firefoxNetConnAdapter{rwc: rw}, &tls.Config{
		ServerName: "cloudflare-dns.com",
		MinVersion: tls.VersionTLS12,
	})
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	reqStr := fmt.Sprintf(
		"POST /dns-query HTTP/1.1\r\nHost: cloudflare-dns.com\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		len(query),
	)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		return nil, err
	}
	if _, err := tlsConn.Write(query); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8192))
}

// firefoxNetConnAdapter wraps an io.ReadWriteCloser as a minimal net.Conn for TLS handshakes over H2 CONNECT pipes.
type firefoxNetConnAdapter struct {
	rwc io.ReadWriteCloser
}

func (a *firefoxNetConnAdapter) Read(b []byte) (int, error)         { return a.rwc.Read(b) }
func (a *firefoxNetConnAdapter) Write(b []byte) (int, error)        { return a.rwc.Write(b) }
func (a *firefoxNetConnAdapter) Close() error                       { return a.rwc.Close() }
func (a *firefoxNetConnAdapter) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (a *firefoxNetConnAdapter) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (a *firefoxNetConnAdapter) SetDeadline(t time.Time) error      { return nil }
func (a *firefoxNetConnAdapter) SetReadDeadline(t time.Time) error  { return nil }
func (a *firefoxNetConnAdapter) SetWriteDeadline(t time.Time) error { return nil }
