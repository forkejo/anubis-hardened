package lib

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TecharoHQ/anubis/internal"
)

func TestStoredChallengeHoldsNoIPOrUserAgent(t *testing.T) {
	srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "./testdata/zero_difficulty.yaml", 0)})
	ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
	t.Cleanup(ts.Close)
	issued := makeChallenge(t, ts, httpClient(t))
	stored, err := srv.store.Get(context.Background(), "challenge:"+issued.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"X-Real-IP", "127.0.0.1", "User-Agent", "Mozilla"} {
		if bytes.Contains(stored, []byte(leak)) {
			t.Errorf("stored challenge holds %q: %s", leak, stored)
		}
	}
}

func TestStoredRefererDropsLongOnes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		referer string
		kept    bool
	}{
		{"none", "", true},
		{"999 characters", strings.Repeat("a", 999), true},
		{"1000 characters", strings.Repeat("a", 1000), false},
		{"999 four-byte characters", strings.Repeat("🙂", 999), true},
		{"1000 escaped characters", strings.Repeat("<", 1000), false},
		{"1000 invalid bytes", strings.Repeat("\xff", 1000), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Referer", tc.referer)
			want := ""
			if tc.kept {
				want = tc.referer
			}
			if got := storedReferer(r); got != want {
				t.Errorf("stored %d bytes, want %d", len(got), len(want))
			}
		})
	}
}
