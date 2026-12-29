package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	CookieName       = "cf_opt_session"
	TTLSeconds       = 7 * 86400
	HubClockSkewSec  = 60
	HubNonceTTLSec   = 120
	HubNonceMaxSize  = 4096
	LoginWindowSec   = 300
	LoginMaxFailures = 5
	LoginLockSec     = 300
)

// Options configures an AuthManager instance.
type Options struct {
	Password       string
	Token          string
	CookieSecret   string
	HubSecret      string
	LocalTokenOnly *bool
}

// AuthManager handles password login, session cookies, local-only Bearer tokens,
// login brute-force rate limiting, and Hub HMAC-SHA256 request signatures.
type AuthManager struct {
	password       string
	token          string
	cookieSecret   string
	hubSecret      string
	localTokenOnly bool

	nonceMu    sync.Mutex
	nonceCache map[string]int64

	loginMu          sync.Mutex
	loginFailures    map[string][]float64
	loginLockedUntil map[string]float64
}

// New constructs an AuthManager. When CookieSecret is empty, it derives
// sha256("{password}:{token}:cf-opt") identically to the Python implementation.
// LocalTokenOnly defaults to true when nil.
func New(opts Options) *AuthManager {
	cookieSecret := opts.CookieSecret
	if cookieSecret == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:cf-opt", opts.Password, opts.Token)))
		cookieSecret = hex.EncodeToString(sum[:])
	}
	localOnly := true
	if opts.LocalTokenOnly != nil {
		localOnly = *opts.LocalTokenOnly
	}
	return &AuthManager{
		password:         opts.Password,
		token:            opts.Token,
		cookieSecret:     cookieSecret,
		hubSecret:        strings.TrimSpace(opts.HubSecret),
		localTokenOnly:   localOnly,
		nonceCache:       make(map[string]int64),
		loginFailures:    make(map[string][]float64),
		loginLockedUntil: make(map[string]float64),
	}
}

// HubSecret returns the configured Hub HMAC signing secret.
func (a *AuthManager) HubSecret() string {
	return a.hubSecret
}

// VerifyPassword compares candidate against the configured password in constant time.
func (a *AuthManager) VerifyPassword(candidate string) bool {
	if a.password == "" || candidate == "" {
		return false
	}
	return hmac.Equal([]byte(candidate), []byte(a.password))
}

// VerifyBearer validates an Authorization: Bearer <token> header.
// When LocalTokenOnly is true and headers contain CF-Connecting-IP or CF-Ray,
// Bearer authentication is unconditionally rejected (returns false).
func (a *AuthManager) VerifyBearer(authHeader string, headers http.Header) bool {
	if a.localTokenOnly && headers != nil {
		cfIP := strings.TrimSpace(headers.Get("CF-Connecting-IP"))
		cfRay := strings.TrimSpace(headers.Get("CF-Ray"))
		if cfIP != "" || cfRay != "" {
			return false
		}
	}
	if a.token == "" || authHeader == "" {
		return false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return false
	}
	supplied := strings.TrimSpace(authHeader[len(prefix):])
	return hmac.Equal([]byte(supplied), []byte(a.token))
}

// HasHubHeaders reports whether request headers carry Hub HMAC authentication headers.
func (a *AuthManager) HasHubHeaders(headers http.Header) bool {
	if headers == nil {
		return false
	}
	return strings.TrimSpace(headers.Get("X-CF-Hub-Sig")) != "" ||
		strings.TrimSpace(headers.Get("X-CF-Hub-Ts")) != ""
}

// VerifyHubSignature validates X-CF-Hub-Ts, X-CF-Hub-Nonce, and X-CF-Hub-Sig.
// Reason codes returned on failure: "unauthorized", "clock_skew", or "replay_detected".
// On success returns (true, "ok").
func (a *AuthManager) VerifyHubSignature(
	headers http.Header,
	method string,
	pathWithQuery string,
	body []byte,
	nowTS *int64,
	secretOverride ...string,
) (bool, string) {
	signingSecret := a.hubSecret
	if len(secretOverride) > 0 {
		signingSecret = strings.TrimSpace(secretOverride[0])
	}
	if signingSecret == "" || headers == nil {
		return false, "unauthorized"
	}

	tsStr := strings.TrimSpace(headers.Get("X-CF-Hub-Ts"))
	nonce := strings.TrimSpace(headers.Get("X-CF-Hub-Nonce"))
	sig := strings.TrimSpace(headers.Get("X-CF-Hub-Sig"))
	if tsStr == "" || nonce == "" || sig == "" {
		return false, "unauthorized"
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false, "unauthorized"
	}

	bodyHash := sha256.Sum256(body)
	canonical := fmt.Sprintf(
		"%s\n%s\n%s\n%s\n%s",
		tsStr,
		nonce,
		strings.ToUpper(method),
		pathWithQuery,
		hex.EncodeToString(bodyHash[:]),
	)
	mac := hmac.New(sha256.New, []byte(signingSecret))
	_, _ = mac.Write([]byte(canonical))
	expectedSig := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(strings.ToLower(sig)), []byte(expectedSig)) {
		return false, "unauthorized"
	}

	now := time.Now().Unix()
	if nowTS != nil {
		now = *nowTS
	}
	if absInt64(now-ts) > HubClockSkewSec {
		return false, "clock_skew"
	}

	a.nonceMu.Lock()
	defer a.nonceMu.Unlock()

	for k, v := range a.nonceCache {
		if absInt64(now-v) > HubNonceTTLSec {
			delete(a.nonceCache, k)
		}
	}
	if _, seen := a.nonceCache[nonce]; seen {
		return false, "replay_detected"
	}
	if len(a.nonceCache) >= HubNonceMaxSize {
		type kv struct {
			k string
			v int64
		}
		items := make([]kv, 0, len(a.nonceCache))
		for k, v := range a.nonceCache {
			items = append(items, kv{k: k, v: v})
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].v < items[j].v
		})
		overflow := len(a.nonceCache) - HubNonceMaxSize + 1
		for i := 0; i < overflow && i < len(items); i++ {
			delete(a.nonceCache, items[i].k)
		}
	}
	a.nonceCache[nonce] = ts
	return true, "ok"
}

// SignHubHeaders produces X-CF-Hub-Ts, X-CF-Hub-Nonce, X-CF-Hub-Sig, and optional X-CF-Hub-Actor headers.
func SignHubHeaders(
	secret string,
	method string,
	pathWithQuery string,
	body []byte,
	actor string,
	nowTS *int64,
	nonceOverride ...string,
) http.Header {
	ts := time.Now().Unix()
	if nowTS != nil {
		ts = *nowTS
	}
	tsStr := strconv.FormatInt(ts, 10)

	var nonce string
	if len(nonceOverride) > 0 && strings.TrimSpace(nonceOverride[0]) != "" {
		nonce = strings.TrimSpace(nonceOverride[0])
	} else {
		buf := make([]byte, 12)
		_, _ = rand.Read(buf)
		nonce = hex.EncodeToString(buf)
	}

	bodyHash := sha256.Sum256(body)
	canonical := fmt.Sprintf(
		"%s\n%s\n%s\n%s\n%s",
		tsStr,
		nonce,
		strings.ToUpper(method),
		pathWithQuery,
		hex.EncodeToString(bodyHash[:]),
	)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	sig := hex.EncodeToString(mac.Sum(nil))

	hdr := make(http.Header)
	hdr.Set("X-CF-Hub-Ts", tsStr)
	hdr.Set("X-CF-Hub-Nonce", nonce)
	hdr.Set("X-CF-Hub-Sig", sig)
	if actorClean := strings.TrimSpace(actor); actorClean != "" {
		hdr.Set("X-CF-Hub-Actor", actorClean)
	}
	return hdr
}

// CheckLoginAllowed returns (allowed, retryAfterSeconds) for the given client IP.
func (a *AuthManager) CheckLoginAllowed(ip string, nowTS ...float64) (bool, int) {
	key := strings.TrimSpace(ip)
	if key == "" {
		key = "unknown"
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if len(nowTS) > 0 {
		now = nowTS[0]
	}

	a.loginMu.Lock()
	defer a.loginMu.Unlock()

	if lockedUntil, ok := a.loginLockedUntil[key]; ok {
		if lockedUntil > now {
			retryAfter := int(math.Ceil(lockedUntil - now))
			if retryAfter < 1 {
				retryAfter = 1
			}
			return false, retryAfter
		}
		delete(a.loginLockedUntil, key)
	}
	return true, 0
}

// RecordLoginResult updates brute-force tracking for the client IP.
func (a *AuthManager) RecordLoginResult(ip string, ok bool, nowTS ...float64) {
	key := strings.TrimSpace(ip)
	if key == "" {
		key = "unknown"
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if len(nowTS) > 0 {
		now = nowTS[0]
	}

	a.loginMu.Lock()
	defer a.loginMu.Unlock()

	if ok {
		delete(a.loginFailures, key)
		delete(a.loginLockedUntil, key)
		return
	}

	prev := a.loginFailures[key]
	fails := make([]float64, 0, len(prev)+1)
	for _, t := range prev {
		if now-t <= LoginWindowSec {
			fails = append(fails, t)
		}
	}
	fails = append(fails, now)
	if len(fails) >= LoginMaxFailures {
		a.loginLockedUntil[key] = now + LoginLockSec
		delete(a.loginFailures, key)
	} else {
		a.loginFailures[key] = fails
	}

	if len(a.loginFailures) > 1024 {
		for k, tsList := range a.loginFailures {
			if len(tsList) == 0 || (now-tsList[len(tsList)-1] > LoginWindowSec) {
				delete(a.loginFailures, k)
			}
		}
	}
	if len(a.loginLockedUntil) > 1024 {
		for k, until := range a.loginLockedUntil {
			if until <= now {
				delete(a.loginLockedUntil, k)
			}
		}
	}
}

func (a *AuthManager) sign(payload string) string {
	mac := hmac.New(sha256.New, []byte(a.cookieSecret))
	_, _ = mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// IssueSessionValue generates a signed session cookie value formatted as "{exp}.{nonce}.{hmac}".
func (a *AuthManager) IssueSessionValue(nowTS ...int64) string {
	now := time.Now().Unix()
	if len(nowTS) > 0 {
		now = nowTS[0]
	}
	exp := now + TTLSeconds
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	nonce := hex.EncodeToString(buf)
	payload := fmt.Sprintf("%d.%s", exp, nonce)
	sig := a.sign(payload)
	return fmt.Sprintf("%s.%s", payload, sig)
}

// VerifySessionCookie verifies a Cookie header string for a valid, non-expired cf_opt_session cookie.
func (a *AuthManager) VerifySessionCookie(cookieHeader string, nowTS ...int64) bool {
	if cookieHeader == "" {
		return false
	}
	now := time.Now().Unix()
	if len(nowTS) > 0 {
		now = nowTS[0]
	}
	prefix := CookieName + "="
	for _, rawPart := range strings.Split(cookieHeader, ";") {
		part := strings.TrimSpace(rawPart)
		if !strings.HasPrefix(part, prefix) {
			continue
		}
		val := strings.TrimSpace(part[len(prefix):])
		pieces := strings.Split(val, ".")
		if len(pieces) != 3 {
			return false
		}
		expStr, nonce, sig := pieces[0], pieces[1], pieces[2]
		exp, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil || exp < now {
			return false
		}
		expected := a.sign(fmt.Sprintf("%s.%s", expStr, nonce))
		return hmac.Equal([]byte(sig), []byte(expected))
	}
	return false
}

// IsAuthenticated checks Authorization Bearer (respecting LocalTokenOnly) or Session Cookie.
func (a *AuthManager) IsAuthenticated(headers http.Header, nowTS ...int64) bool {
	if headers == nil {
		return false
	}
	authH := headers.Get("Authorization")
	if a.VerifyBearer(authH, headers) {
		return true
	}
	cookieH := headers.Get("Cookie")
	return a.VerifySessionCookie(cookieH, nowTS...)
}

// VerifyRequest authenticates via Hub HMAC headers (if present) or standard Bearer/Session auth.
func (a *AuthManager) VerifyRequest(
	method string,
	pathWithQuery string,
	body []byte,
	headers http.Header,
	nowTS ...int64,
) (bool, string) {
	var tsPtr *int64
	if len(nowTS) > 0 {
		ts := nowTS[0]
		tsPtr = &ts
	}
	if a.HasHubHeaders(headers) {
		return a.VerifyHubSignature(headers, method, pathWithQuery, body, tsPtr)
	}
	if a.IsAuthenticated(headers, nowTS...) {
		return true, "ok"
	}
	return false, "unauthorized"
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
