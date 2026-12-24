package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/net/http2"
)

const (
	firefoxOAuthClientID      = "5882386c6d801776"
	firefoxOAuthAuthURL       = "https://accounts.firefox.com/authorization"
	firefoxOAuthTokenURL      = "https://api.accounts.firefox.com/v1/oauth/token"
	firefoxOAuthScope         = "profile https://identity.mozilla.com/apps/vpn"
	firefoxOAuthRedirectURI   = "urn:ietf:wg:oauth:2.0:oob:oauth-redirect-webchannel"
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
	"hu": "hu.m1.fastly-masque.net",
	"sk": "sk.m1.fastly-masque.net",
	"si": "si.m1.fastly-masque.net",
	"hr": "hr.m1.fastly-masque.net",
	"ee": "ee.m1.fastly-masque.net",
	"lv": "lv.m1.fastly-masque.net",
	"lt": "lt.m1.fastly-masque.net",
	"lu": "lu.m1.fastly-masque.net",
	"is": "is.m1.fastly-masque.net",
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
	q.Set("action", "email")
	q.Set("context", "oauth_webchannel_v1")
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
	applyFxABrowserHeaders(req, "application/json, text/plain, */*")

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
	upstreamDial := directDialer.DialContext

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

const (
	firefoxFxAAccountBaseURL = "https://api.accounts.firefox.com"
)

// deriveFxAAuthPW implements Mozilla Accounts key stretching:
// PBKDF2-HMAC-SHA256(password, "identity.mozilla.com/picl/v1/quickStretch:"+lower(email), 1000, 32)
// followed by HKDF-SHA256(quickStretchedPW, nil, "identity.mozilla.com/picl/v1/authPW", 32).
func deriveFxAAuthPW(email, password string) (string, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" || password == "" {
		return "", errors.New("ایمیل و رمز عبور الزامی هستند")
	}
	salt := "identity.mozilla.com/picl/v1/quickStretch:" + normEmail
	quickStretched := pbkdf2.Key([]byte(password), []byte(salt), 1000, 32, sha256.New)
	r := hkdf.New(sha256.New, quickStretched, nil, []byte("identity.mozilla.com/picl/v1/authPW"))
	authPW := make([]byte, 32)
	if _, err := io.ReadFull(r, authPW); err != nil {
		return "", err
	}
	return hex.EncodeToString(authPW), nil
}

// buildFxAHawkHeader derives Hawk credentials from a hex FxA sessionToken and signs the HTTP request.
func buildFxAHawkHeader(sessionTokenHex, method, rawURL, contentType string, body []byte) (string, error) {
	tokBytes, err := hex.DecodeString(strings.TrimSpace(sessionTokenHex))
	if err != nil || len(tokBytes) == 0 {
		return "", errors.New("invalid sessionToken hex")
	}
	r := hkdf.New(sha256.New, tokBytes, nil, []byte("identity.mozilla.com/picl/v1/sessionToken"))
	derived := make([]byte, 64)
	if _, err := io.ReadFull(r, derived); err != nil {
		return "", err
	}
	tokenID := hex.EncodeToString(derived[:32])
	reqHMACKey := derived[32:64]

	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}

	nonceBytes := make([]byte, 6)
	_, _ = rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes)
	ts := strconv.FormatInt(time.Now().Unix(), 10)

	ctNorm := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	pHash := ""
	if len(body) > 0 || ctNorm != "" {
		h := sha256.New()
		h.Write([]byte("hawk.1.payload\n"))
		h.Write([]byte(ctNorm + "\n"))
		h.Write(body)
		h.Write([]byte("\n"))
		pHash = base64.StdEncoding.EncodeToString(h.Sum(nil))
	}

	normalized := strings.Join([]string{
		"hawk.1.header",
		ts,
		nonce,
		strings.ToUpper(method),
		reqURI,
		strings.ToLower(host),
		port,
		pHash,
		"",
		"",
	}, "\n") + "\n"

	mac := hmac.New(sha256.New, reqHMACKey)
	mac.Write([]byte(normalized))
	macB64 := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	if pHash != "" {
		return fmt.Sprintf(`Hawk id="%s", ts="%s", nonce="%s", hash="%s", mac="%s"`, tokenID, ts, nonce, pHash, macB64), nil
	}
	return fmt.Sprintf(`Hawk id="%s", ts="%s", nonce="%s", mac="%s"`, tokenID, ts, nonce, macB64), nil
}

type fxaLoginRequest struct {
	Email              string `json:"email"`
	Password           string `json:"password"`
	UnblockCode        string `json:"unblock_code"`
	OTPCode            string `json:"otp_code"`
	CaptchaID          string `json:"captcha_id"`
	CaptchaCode        string `json:"captcha_code"`
	SessionToken       string `json:"session_token"`
	VerificationMethod string `json:"verification_method"`
}

type fxaLoginResponse struct {
	OK                 bool   `json:"ok"`
	Email              string `json:"email,omitempty"`
	AccessToken        string `json:"access_token,omitempty"`
	RefreshToken       string `json:"refresh_token,omitempty"`
	SessionToken       string `json:"session_token,omitempty"`
	NeedsUnblock       bool   `json:"needs_unblock,omitempty"`
	NeedsOTP           bool   `json:"needs_otp,omitempty"`
	NeedsCaptcha       bool   `json:"needs_captcha,omitempty"`
	CaptchaID          string `json:"captcha_id,omitempty"`
	CaptchaImage       string `json:"captcha_image,omitempty"`
	NeedsBrowserOAuth  bool   `json:"needs_browser_oauth,omitempty"`
	HTTPStatus         int    `json:"http_status,omitempty"`
	VerificationMethod string `json:"verification_method,omitempty"`
	Error              string `json:"error,omitempty"`
}

// extractFxACaptchaChallenge parses genuine CAPTCHA image challenge fields returned by
// Mozilla Accounts or an upstream auth gateway. It never synthesizes fake CAPTCHA images.
func extractFxACaptchaChallenge(body []byte) (captchaID, captchaImage string, ok bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return "", "", false
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return "", "", false
	}
	strOf := func(keys ...string) string {
		for _, k := range keys {
			if v, exists := raw[k]; exists {
				if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	cid := strOf("captcha_id", "captchaId", "challenge_id", "challengeId")
	img := strOf("captcha_image", "captchaImage", "captcha_svg", "captcha_url", "captchaUrl", "image")
	if img == "" {
		if nested, exists := raw["captcha"].(map[string]interface{}); exists {
			if s, isStr := nested["id"].(string); isStr && cid == "" {
				cid = strings.TrimSpace(s)
			}
			for _, nk := range []string{"image", "data", "svg", "url"} {
				if s, isStr := nested[nk].(string); isStr && strings.TrimSpace(s) != "" {
					img = strings.TrimSpace(s)
					break
				}
			}
		}
	}
	if img == "" {
		return cid, "", false
	}
	return cid, img, true
}

// FirefoxDeriveAuthPWJSON exposes the tested PBKDF2+HKDF authPW derivation to Android's
// native BoringSSL HTTP fallback so Go and Kotlin share the exact same key stretching logic.
func FirefoxDeriveAuthPWJSON(reqJSON string) string {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(reqJSON)), &req); err != nil {
		return `{"ok":false,"error":"درخواست نامعتبر است."}`
	}
	authPW, err := deriveFxAAuthPW(req.Email, req.Password)
	if err != nil {
		b, _ := json.Marshal(map[string]interface{}{"ok": false, "error": err.Error()})
		return string(b)
	}
	b, _ := json.Marshal(map[string]interface{}{"ok": true, "auth_pw": authPW})
	return string(b)
}

func marshalFxaResp(r fxaLoginResponse) string {
	b, _ := json.Marshal(r)
	return string(b)
}

func applyFxABrowserHeaders(req *http.Request, accept string) {
	if strings.TrimSpace(accept) == "" {
		accept = "application/json, text/plain, */*"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Origin", "https://accounts.firefox.com")
	req.Header.Set("Referer", "https://accounts.firefox.com/")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-site")
	req.Header.Set("DNT", "1")
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)
}

func fxaDoJSON(ctx context.Context, cli *http.Client, method, fullURL, hawkSessionHex string, payload interface{}) (int, []byte, error) {
	var body []byte
	var ct string
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = b
		ct = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	applyFxABrowserHeaders(req, "application/json, text/plain, */*")
	if strings.TrimSpace(hawkSessionHex) != "" {
		hdr, hErr := buildFxAHawkHeader(hawkSessionHex, method, fullURL, ct, body)
		if hErr != nil {
			return 0, nil, hErr
		}
		req.Header.Set("Authorization", hdr)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, respBody, nil
}

func fxaFetchProfileEmail(ctx context.Context, cli *http.Client, accessToken string) string {
	tok := strings.TrimSpace(accessToken)
	if tok == "" {
		return ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://profile.accounts.firefox.com/v1/profile", nil)
	if err != nil {
		return ""
	}
	applyFxABrowserHeaders(req, "application/json, text/plain, */*")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := cli.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	var prof struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(body, &prof); err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(prof.Email))
}

func fxaExchangeAuthCodeWithPKCE(ctx context.Context, cli *http.Client, code, verifier, knownEmail, redirectURI string) fxaLoginResponse {
	cleanCode := strings.TrimSpace(code)
	cleanVerifier := strings.TrimSpace(verifier)
	if cleanCode == "" || cleanVerifier == "" {
		return fxaLoginResponse{OK: false, Error: "کد OAuth یا کلید PKCE نامعتبر است."}
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", firefoxOAuthClientID)
	form.Set("code", cleanCode)
	form.Set("code_verifier", cleanVerifier)
	if rURI := strings.TrimSpace(redirectURI); rURI != "" {
		form.Set("redirect_uri", rURI)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, firefoxOAuthTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fxaLoginResponse{OK: false, Error: err.Error()}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	applyFxABrowserHeaders(req, "application/json, text/plain, */*")
	resp, err := cli.Do(req)
	if err != nil {
		return fxaLoginResponse{OK: false, Error: "دریافت توکن از فایرفاکس ناموفق بود: " + err.Error()}
	}
	defer resp.Body.Close()
	tBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fxaLoginResponse{
			OK:         false,
			HTTPStatus: resp.StatusCode,
			Error:      fmt.Sprintf("تبدیل کد OAuth به توکن ناموفق بود (HTTP %d).", resp.StatusCode),
		}
	}
	var tokOut struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tBody, &tokOut); err != nil || strings.TrimSpace(tokOut.AccessToken) == "" {
		return fxaLoginResponse{OK: false, Error: "پاسخ توکن فایرفاکس نامعتبر بود."}
	}
	accTok := strings.TrimSpace(tokOut.AccessToken)
	refTok := strings.TrimSpace(tokOut.RefreshToken)
	finalEmail := strings.ToLower(strings.TrimSpace(knownEmail))
	if finalEmail == "" {
		finalEmail = fxaFetchProfileEmail(ctx, cli, accTok)
	}
	return fxaLoginResponse{
		OK:           true,
		Email:        finalEmail,
		AccessToken:  accTok,
		RefreshToken: refTok,
	}
}

// FirefoxExchangeOAuthCodeJSON exchanges a Mozilla Accounts OAuth PKCE authorization code
// for access_token/refresh_token and fetches the account email from the profile endpoint.
func FirefoxExchangeOAuthCodeJSON(reqJSON string) string {
	var req struct {
		Code         string `json:"code"`
		CodeVerifier string `json:"code_verifier"`
		Email        string `json:"email"`
		RedirectURI  string `json:"redirect_uri"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(reqJSON)), &req); err != nil {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "درخواست تبدیل کد OAuth نامعتبر است."})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	cli := &http.Client{
		Timeout: 18 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	return marshalFxaResp(fxaExchangeAuthCodeWithPKCE(ctx, cli, req.Code, req.CodeVerifier, req.Email, req.RedirectURI))
}

func fxaExchangeSessionForOAuth(ctx context.Context, cli *http.Client, email, sessionToken string) fxaLoginResponse {
	verifier, challenge, state, err := generateFirefoxPKCEPair()
	if err != nil {
		return fxaLoginResponse{OK: false, Error: "خطا در تولید کلید PKCE"}
	}
	authURL := firefoxFxAAccountBaseURL + "/v1/oauth/authorization"
	authPayload := map[string]interface{}{
		"client_id":             firefoxOAuthClientID,
		"scope":                 firefoxOAuthScope,
		"access_type":           "offline",
		"response_type":         "code",
		"state":                 state,
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
		"acr_values":            "AAL1",
	}
	st, body, err := fxaDoJSON(ctx, cli, http.MethodPost, authURL, sessionToken, authPayload)
	if err != nil {
		return fxaLoginResponse{OK: false, Error: "خطا در ارتباط با سرور OAuth فایرفاکس: " + err.Error()}
	}
	if st == http.StatusNotAcceptable {
		return fxaLoginResponse{
			OK:                false,
			NeedsBrowserOAuth: true,
			HTTPStatus:        st,
			Error:             "فایرفاکس درخواست مستقیم API را محدود کرد (HTTP 406).",
		}
	}
	if st < 200 || st >= 300 {
		var fxaErr struct {
			Errno   int    `json:"errno"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &fxaErr)
		if fxaErr.Errno == 138 {
			return fxaLoginResponse{
				OK:                 false,
				NeedsOTP:           true,
				SessionToken:       sessionToken,
				VerificationMethod: "email-otp",
				Error:              "این حساب نیاز به تایید دارد؛ کد ارسال‌شده به ایمیل فایرفاکس را وارد کنید.",
			}
		}
		msg := strings.TrimSpace(fxaErr.Message)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", st)
		}
		return fxaLoginResponse{OK: false, HTTPStatus: st, Error: "صدور مجوز OAuth ناموفق بود: " + msg}
	}
	var authOut struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &authOut); err != nil || strings.TrimSpace(authOut.Code) == "" {
		return fxaLoginResponse{OK: false, Error: "کد OAuth از سرور فایرفاکس دریافت نشد."}
	}
	return fxaExchangeAuthCodeWithPKCE(ctx, cli, authOut.Code, verifier, email, "")
}

// FirefoxLoginWithEmailJSON performs a real Mozilla Accounts (FxA) sign-in using PBKDF2+HKDF authPW,
// handles native CAPTCHA image challenges, email OTP / TOTP / Unblock Code challenges honestly,
// signals HTTP 406 WAF blocks for Android BoringSSL / external phone browser fallback, and exchanges
// the verified sessionToken for OAuth tokens. Passwords are never stored or echoed.
func FirefoxLoginWithEmailJSON(reqJSON string) string {
	var req fxaLoginRequest
	if err := json.Unmarshal([]byte(strings.TrimSpace(reqJSON)), &req); err != nil {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "درخواست ورود نامعتبر است."})
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || !strings.Contains(email, "@") {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "لطفاً یک ایمیل معتبر فایرفاکس وارد کنید."})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Second)
	defer cancel()
	cli := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}

	// Step 2: Verify OTP / TOTP using existing sessionToken
	otp := strings.TrimSpace(req.OTPCode)
	sessTok := strings.TrimSpace(req.SessionToken)
	if otp != "" && sessTok != "" {
		vMethod := strings.ToLower(strings.TrimSpace(req.VerificationMethod))
		endpoint := "/v1/session/verify_code"
		payload := map[string]interface{}{"code": otp}
		if vMethod == "totp-2fa" || vMethod == "totp" {
			endpoint = "/v1/session/verify/totp"
		}
		st, body, err := fxaDoJSON(ctx, cli, http.MethodPost, firefoxFxAAccountBaseURL+endpoint, sessTok, payload)
		if err != nil {
			return marshalFxaResp(fxaLoginResponse{OK: false, NeedsOTP: true, SessionToken: sessTok, VerificationMethod: vMethod, Error: "خطا در تایید کد: " + err.Error()})
		}
		if st == http.StatusNotAcceptable {
			return marshalFxaResp(fxaLoginResponse{
				OK:                false,
				NeedsBrowserOAuth: true,
				HTTPStatus:        st,
				Error:             "فایرفاکس درخواست مستقیم API را محدود کرد (HTTP 406).",
			})
		}
		if st < 200 || st >= 300 {
			var fxaErr struct {
				Message string `json:"message"`
			}
			_ = json.Unmarshal(body, &fxaErr)
			msg := strings.TrimSpace(fxaErr.Message)
			if msg == "" {
				msg = "کد تایید نادرست یا منقضی شده است."
			}
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, NeedsOTP: true, SessionToken: sessTok, VerificationMethod: vMethod, Error: msg})
		}
		return marshalFxaResp(fxaExchangeSessionForOAuth(ctx, cli, email, sessTok))
	}

	// Step 1: Login with email + PBKDF2/HKDF stretched authPW
	authPW, err := deriveFxAAuthPW(email, req.Password)
	if err != nil {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: err.Error()})
	}
	loginPayload := map[string]interface{}{
		"email":              email,
		"authPW":             authPW,
		"reason":             "signin",
		"verificationMethod": "email-otp",
	}
	if ub := strings.TrimSpace(req.UnblockCode); ub != "" {
		loginPayload["unblockCode"] = strings.ToUpper(ub)
	}
	if cid := strings.TrimSpace(req.CaptchaID); cid != "" {
		loginPayload["captchaId"] = cid
	}
	if cc := strings.TrimSpace(req.CaptchaCode); cc != "" {
		loginPayload["captcha"] = cc
		loginPayload["captchaCode"] = cc
	}
	st, body, err := fxaDoJSON(ctx, cli, http.MethodPost, firefoxFxAAccountBaseURL+"/v1/account/login", "", loginPayload)
	if err != nil {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "اتصال به سرور Mozilla Accounts برقرار نشد: " + err.Error()})
	}
	if st == http.StatusNotAcceptable {
		return marshalFxaResp(fxaLoginResponse{
			OK:                false,
			NeedsBrowserOAuth: true,
			HTTPStatus:        st,
			Error:             "سرور فایرفاکس ورود مستقیم API را محدود کرد (HTTP 406).",
		})
	}
	if st < 200 || st >= 300 {
		if cid, cImg, hasCaptcha := extractFxACaptchaChallenge(body); hasCaptcha {
			return marshalFxaResp(fxaLoginResponse{
				OK:           false,
				HTTPStatus:   st,
				NeedsCaptcha: true,
				CaptchaID:    cid,
				CaptchaImage: cImg,
				Error:        "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.",
			})
		}
		var fxaErr struct {
			Errno   int    `json:"errno"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &fxaErr)
		switch fxaErr.Errno {
		case 102:
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, Error: "حسابی با این ایمیل در فایرفاکس یافت نشد. ابتدا ثبت‌نام کنید."})
		case 103:
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, Error: "رمز عبور نادرست است."})
		case 114:
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, Error: "تعداد تلاش‌ها زیاد بوده است؛ چند دقیقه دیگر امتحان کنید."})
		case 125:
			// Mozilla anti-bot/unblock challenge: request unblock code to the user's email
			_, _, _ = fxaDoJSON(ctx, cli, http.MethodPost, firefoxFxAAccountBaseURL+"/v1/account/login/send_unblock_code", "", map[string]interface{}{"email": email})
			return marshalFxaResp(fxaLoginResponse{
				OK:           false,
				HTTPStatus:   st,
				NeedsUnblock: true,
				Error:        "فایرفاکس درخواست تایید امنیتی (Unblock Code) داد و کد را به ایمیل شما ارسال کرد. کد ۸ حرفی ایمیل را وارد کنید و دوباره بزنید.",
			})
		case 127:
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, NeedsUnblock: true, Error: "کد امنیتی (Unblock Code) نامعتبر است؛ کد جدید را از ایمیل وارد کنید."})
		default:
			msg := strings.TrimSpace(fxaErr.Message)
			if msg == "" {
				msg = fmt.Sprintf("HTTP %d", st)
			}
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, Error: "ورود ناموفق بود: " + msg})
		}
	}

	var loginOut struct {
		SessionToken       string `json:"sessionToken"`
		Verified           bool   `json:"verified"`
		VerificationMethod string `json:"verificationMethod"`
	}
	if err := json.Unmarshal(body, &loginOut); err != nil || strings.TrimSpace(loginOut.SessionToken) == "" {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "پاسخ ورود از فایرفاکس ناقص بود."})
	}
	if !loginOut.Verified {
		vMethod := strings.TrimSpace(loginOut.VerificationMethod)
		if vMethod == "" {
			vMethod = "email-otp"
		}
		promptMsg := "کد تایید ارسال‌شده به ایمیل فایرفاکس شما را وارد کنید."
		if vMethod == "totp-2fa" {
			promptMsg = "کد ۶ رقمی اپلیکیشن احراز هویت (2FA) را وارد کنید."
		}
		return marshalFxaResp(fxaLoginResponse{
			OK:                 false,
			NeedsOTP:           true,
			SessionToken:       strings.TrimSpace(loginOut.SessionToken),
			VerificationMethod: vMethod,
			Error:              promptMsg,
		})
	}
	return marshalFxaResp(fxaExchangeSessionForOAuth(ctx, cli, email, strings.TrimSpace(loginOut.SessionToken)))
}
