package lib

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/internal"
	"github.com/golang-jwt/jwt/v5"
)

func restrictionHMAC(t *testing.T, secret []byte, value string) string {
	t.Helper()
	key, err := hkdf.Key(sha256.New, secret, nil, "anubis-unbranded jwt restriction v1", sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestJWTRestrictionIsKeyedHMAC(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	hsSecret := bytes.Repeat([]byte("s"), 64)
	claims := map[string]string{}
	for _, tt := range []struct {
		name   string
		opts   Options
		secret []byte
	}{
		{name: "ed25519", opts: Options{ED25519PrivateKey: ed25519.NewKeyFromSeed(seed)}, secret: seed},
		{name: "hs512", opts: Options{HS512Secret: hsSecret}, secret: hsSecret},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.Next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
			tt.opts.Policy = loadPolicies(t, "./testdata/zero_difficulty.yaml", 0)
			tt.opts.JWTRestrictionHeader = "X-Real-IP"
			tt.opts.CookieExpiration = time.Hour
			srv := spawnAnubis(t, tt.opts)
			ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
			t.Cleanup(ts.Close)
			ip, _, _ := net.SplitHostPort(ts.Listener.Addr().String())
			cli := httpClient(t)
			resp := handleChallengeZeroDifficulty(t, ts, cli, makeChallenge(t, ts, cli))
			_ = resp.Body.Close()
			auth := authCookie(srv, resp)
			if auth == nil {
				t.Fatal("no auth cookie")
			}
			parsed := jwt.MapClaims{}
			if _, _, err := jwt.NewParser().ParseUnverified(auth.Value, parsed); err != nil {
				t.Fatal(err)
			}
			claim, _ := parsed["restriction"].(string)
			claims[tt.name] = claim
			if claim == ip || claim == internal.SHA256sum(ip) || claim != restrictionHMAC(t, tt.secret, ip) {
				t.Fatalf("restriction claim %q is not the keyed HMAC of %s", claim, ip)
			}

			parsed["restriction"] = restrictionHMAC(t, []byte("other key"), ip)
			otherKey, err := srv.signJWT(parsed)
			if err != nil {
				t.Fatal(err)
			}
			for _, visit := range []struct {
				name, ip, token string
				pass            bool
			}{
				{name: "same ip", ip: ip, token: auth.Value, pass: true},
				{name: "other ip", ip: "192.0.2.1", token: auth.Value},
				{name: "claim from other key", ip: ip, token: otherKey},
			} {
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Header.Set("X-Real-IP", visit.ip)
				req.Header.Set("User-Agent", "Mozilla/5.0")
				req.AddCookie(&http.Cookie{Name: auth.Name, Value: visit.token})
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				if passed := rec.Code == http.StatusTeapot; passed != visit.pass {
					t.Errorf("%s: passed = %v, want %v", visit.name, passed, visit.pass)
				}
			}
		})
	}
	if claims["ed25519"] == claims["hs512"] {
		t.Error("ed25519 and hs512 keys give the same restriction claim")
	}
}
