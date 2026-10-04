package lib

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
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
