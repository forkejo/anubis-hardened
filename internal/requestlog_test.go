package internal

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetRequestLoggerOmitsClientIP(t *testing.T) {
	const ip = "198.51.100.7"
	var buf bytes.Buffer
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Forwarded-For", ip)
	r.Header.Set("X-Real-IP", ip)
	GetRequestLogger(slog.New(slog.NewJSONHandler(&buf, nil)), r).Info("request")
	if strings.Contains(buf.String(), ip) {
		t.Errorf("request log holds the client IP: %s", buf.String())
	}
}
