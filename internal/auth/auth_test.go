package auth

import (
	"net/http"
	"strings"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

func TestPasswordSessionAndBearer(t *testing.T) {
	mgr := New(Options{
		Password:     "s3cr3t!",
		Token:        "tok_abc",
		CookieSecret: "sec",
		HubSecret:    "hubsec",
	})

	if !mgr.VerifyPassword("s3cr3t!") {
		t.Fatal("expected valid password")
	}
	if mgr.VerifyPassword("wrong") || mgr.VerifyPassword("") {
		t.Fatal("expected invalid password rejection")
	}

	// Local Bearer succeeds without CF headers, fails with CF-Connecting-IP or CF-Ray.
	if !mgr.VerifyBearer("Bearer tok_abc", nil) {
		t.Fatal("expected local bearer accepted")
	}
	if mgr.VerifyBearer("Bearer bad", nil) || mgr.VerifyBearer("tok_abc", nil) {
		t.Fatal("expected malformed/wrong bearer rejected")
	}
	hdrCFIP := http.Header{"Cf-Connecting-Ip": []string{"203.0.113.10"}}
	if mgr.VerifyBearer("Bearer tok_abc", hdrCFIP) {
		t.Fatal("expected public CF-Connecting-IP bearer rejected when LocalTokenOnly=true")
	}
	hdrCFRay := http.Header{"Cf-Ray": []string{"8f123456-SJC"}}
	if mgr.VerifyBearer("Bearer tok_abc", hdrCFRay) {
		t.Fatal("expected public CF-Ray bearer rejected when LocalTokenOnly=true")
	}

	// LocalTokenOnly=false allows Bearer even with CF headers.
	mgrPublic := New(Options{
		Password:       "s3cr3t!",
		Token:          "tok_abc",
		LocalTokenOnly: boolPtr(false),
	})
	if !mgrPublic.VerifyBearer("Bearer tok_abc", hdrCFIP) {
		t.Fatal("expected bearer accepted when LocalTokenOnly=false")
	}

	// Session cookie format {exp}.{nonce}.{hmac}
	cval := mgr.IssueSessionValue(1000)
	parts := strings.Split(cval, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 dot-separated cookie parts, got %q", cval)
	}
	cookieHdr := "other=1; " + CookieName + "=" + cval + "; theme=dark"
	if !mgr.VerifySessionCookie(cookieHdr, 1500) {
		t.Fatal("expected valid session cookie")
	}
	if mgr.VerifySessionCookie(cookieHdr, 1000+TTLSeconds+10) {
		t.Fatal("expected expired session cookie rejected")
	}
	if mgr.VerifySessionCookie(CookieName+"="+cval+"tamper", 1500) {
		t.Fatal("expected tampered session cookie rejected")
	}
}

func TestHubHMACAndReplayProtection(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	mgr := New(Options{
		Password:  "pw",
		Token:     "tk",
		HubSecret: secret,
	})

	now := int64(1700000000)
	body := []byte(`{"mode":"auto"}`)
	hdrs := SignHubHeaders(secret, "POST", "/api/tunnel/select?async=1", body, "hub-oracle", &now, "nonce-1")

	ok, reason := mgr.VerifyHubSignature(hdrs, "POST", "/api/tunnel/select?async=1", body, &now)
	if !ok || reason != "ok" {
		t.Fatalf("expected ok, got (%v, %q)", ok, reason)
	}

	// Replay with same nonce within TTL.
	nowPlus := now + 6
	ok, reason = mgr.VerifyHubSignature(hdrs, "POST", "/api/tunnel/select?async=1", body, &nowPlus)
	if ok || reason != "replay_detected" {
		t.Fatalf("expected replay_detected, got (%v, %q)", ok, reason)
	}

	// Body tamper fails with unauthorized.
	hdrs2 := SignHubHeaders(secret, "POST", "/api/tunnel/select?async=1", body, "hub-oracle", &now, "nonce-2")
	ok, reason = mgr.VerifyHubSignature(hdrs2, "POST", "/api/tunnel/select?async=1", []byte(`{"mode":"manual"}`), &now)
	if ok || reason != "unauthorized" {
		t.Fatalf("expected unauthorized on tampered body, got (%v, %q)", ok, reason)
	}

	// Clock skew > 60s fails with clock_skew.
	skewTS := now - (HubClockSkewSec + 10)
	hdrsSkew := SignHubHeaders(secret, "GET", "/api/status", nil, "hub-oracle", &skewTS, "nonce-skew")
	ok, reason = mgr.VerifyHubSignature(hdrsSkew, "GET", "/api/status", nil, &now)
	if ok || reason != "clock_skew" {
		t.Fatalf("expected clock_skew, got (%v, %q)", ok, reason)
	}

	// VerifyRequest integrates Hub HMAC and Bearer with CF-Connecting-IP rejection.
	ok, reason = mgr.VerifyRequest("GET", "/api/status", nil, http.Header{
		"Authorization":    []string{"Bearer tk"},
		"Cf-Connecting-Ip": []string{"198.51.100.77"},
	}, now)
	if ok || reason != "unauthorized" {
		t.Fatalf("expected public bearer rejected via VerifyRequest, got (%v, %q)", ok, reason)
	}
}

func TestLoginRateLimiter(t *testing.T) {
	mgr := New(Options{Password: "pw"})
	ip := "198.51.100.5"
	t0 := 1000.0

	for i := 0; i < LoginMaxFailures; i++ {
		allowed, _ := mgr.CheckLoginAllowed(ip, t0+float64(i))
		if !allowed {
			t.Fatalf("attempt %d should still be allowed", i)
		}
		mgr.RecordLoginResult(ip, false, t0+float64(i))
	}

	allowed, retryAfter := mgr.CheckLoginAllowed(ip, t0+10)
	if allowed || retryAfter <= 0 {
		t.Fatalf("expected lockout after %d failures, got allowed=%v retryAfter=%d", LoginMaxFailures, allowed, retryAfter)
	}

	// Another IP is unaffected.
	if ok, _ := mgr.CheckLoginAllowed("198.51.100.6", t0+10); !ok {
		t.Fatal("other IP should not be locked")
	}

	// Unlocked after LoginLockSec.
	if ok, _ := mgr.CheckLoginAllowed(ip, t0+LoginLockSec+10); !ok {
		t.Fatal("expected IP unlocked after lock window")
	}
}
