package lib

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

const (
	jwtRestrictionKeyInfo = "anubis-unbranded jwt restriction v1"
	cookieRetryKeyInfo    = "anubis-unbranded cookie retry v1"
)

func (s *Server) jwtRestriction(value string) string {
	return s.keyedHash(jwtRestrictionKeyInfo, value)
}

func (s *Server) keyedHash(info, value string) string {
	secret := s.hs512Secret
	if len(secret) == 0 {
		if len(s.ed25519Priv) != ed25519.PrivateKeySize {
			return ""
		}
		secret = s.ed25519Priv.Seed()
	}

	key, err := hkdf.Key(sha256.New, secret, nil, info, sha256.Size)
	if err != nil {
		return ""
	}

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) jwtRestrictionMatches(claim any, value string) bool {
	got, ok := claim.(string)
	want := s.jwtRestriction(value)
	return ok && want != "" && hmac.Equal([]byte(got), []byte(want))
}
