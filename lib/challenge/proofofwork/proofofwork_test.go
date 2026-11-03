package proofofwork

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
)

func mkRequest(t *testing.T, values map[string]string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	if err != nil {
		t.Fatal(err)
	}

	q := req.URL.Query()

	for k, v := range values {
		q.Set(k, v)
	}

	req.URL.RawQuery = q.Encode()

	return req
}

// TestValidateNilRuleChallenge reproduces the panic from
// https://github.com/TecharoHQ/anubis/issues/1463
//
// When a threshold rule matches during PassChallenge, check() can return
// a policy.Bot with Challenge == nil. After hydrateChallengeRule fails to
// run (or the error path hits before it), Validate dereferences
// rule.Challenge.Difficulty and panics.
func TestValidateNilRuleChallenge(t *testing.T) {
	i := &Impl{Algorithm: "fast"}
	lg := slog.With()

	// This is the exact response for SHA256("hunter" + "0") with 0 leading zeros required.
	const challengeStr = "hunter"
	const response = "2652bdba8fb4d2ab39ef28d8534d7694c557a4ae146c1e9237bd8d950280500e"

	req := mkRequest(t, map[string]string{
		"nonce":       "0",
		"elapsedTime": "69",
		"response":    response,
	})

	for _, tc := range []struct {
		name  string
		input *challenge.ValidateInput
	}{
		{
			name: "nil-rule-challenge",
			input: &challenge.ValidateInput{
				Rule:      &policy.Bot{},
				Challenge: &challenge.Challenge{RandomData: challengeStr},
			},
		},
		{
			name: "nil-rule",
			input: &challenge.ValidateInput{
				Challenge: &challenge.Challenge{RandomData: challengeStr},
			},
		},
		{
			name:  "nil-challenge",
			input: &challenge.ValidateInput{Rule: &policy.Bot{Challenge: &config.ChallengeRules{Algorithm: "fast"}}},
		},
		{
			name:  "nil-input",
			input: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := i.Validate(req, lg, tc.input)
			if !errors.Is(err, challenge.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput, got: %v", err)
			}
		})
	}
}

func TestBasic(t *testing.T) {
	i := &Impl{Algorithm: "fast"}
	bot := &policy.Bot{
		Challenge: &config.ChallengeRules{
			Algorithm:  "fast",
			Difficulty: 0,
		},
	}
	const challengeStr = "hunter"
	const response = "2652bdba8fb4d2ab39ef28d8534d7694c557a4ae146c1e9237bd8d950280500e"

	for _, cs := range []struct {
		name         string
		req          *http.Request
		err          error
		challengeStr string
	}{
		{
			name: "allgood",
			req: mkRequest(t, map[string]string{
				"nonce":       "0",
				"elapsedTime": "69",
				"response":    response,
			}),
			err:          nil,
			challengeStr: challengeStr,
		},
		{
			name:         "no-params",
			req:          mkRequest(t, map[string]string{}),
			err:          challenge.ErrMissingField,
			challengeStr: challengeStr,
		},
		{
			name: "missing-nonce",
			req: mkRequest(t, map[string]string{
				"elapsedTime": "69",
				"response":    response,
			}),
			err:          challenge.ErrMissingField,
			challengeStr: challengeStr,
		},
		{
			name: "missing-elapsedTime",
			req: mkRequest(t, map[string]string{
				"nonce":    "0",
				"response": response,
			}),
			err:          challenge.ErrMissingField,
			challengeStr: challengeStr,
		},
		{
			name: "missing-response",
			req: mkRequest(t, map[string]string{
				"nonce":       "0",
				"elapsedTime": "69",
			}),
			err:          challenge.ErrMissingField,
			challengeStr: challengeStr,
		},
		{
			name: "wrong-nonce-format",
			req: mkRequest(t, map[string]string{
				"nonce":       "taco",
				"elapsedTime": "69",
				"response":    response,
			}),
			err:          challenge.ErrInvalidFormat,
			challengeStr: challengeStr,
		},
		{
			name: "wrong-elapsedTime-format",
			req: mkRequest(t, map[string]string{
				"nonce":       "0",
				"elapsedTime": "taco",
				"response":    response,
			}),
			err:          challenge.ErrInvalidFormat,
			challengeStr: challengeStr,
		},
		{
			name: "nan-elapsedTime",
			req: mkRequest(t, map[string]string{
				"nonce":       "0",
				"elapsedTime": "NaN",
				"response":    response,
			}),
			err:          challenge.ErrInvalidFormat,
			challengeStr: challengeStr,
		},
		{
			name: "inf-elapsedTime",
			req: mkRequest(t, map[string]string{
				"nonce":       "0",
				"elapsedTime": "+Inf",
				"response":    response,
			}),
			err:          challenge.ErrInvalidFormat,
			challengeStr: challengeStr,
		},
		{
			name: "negative-elapsedTime",
			req: mkRequest(t, map[string]string{
				"nonce":       "0",
				"elapsedTime": "-1",
				"response":    response,
			}),
			err:          challenge.ErrInvalidFormat,
			challengeStr: challengeStr,
		},
		{
			name: "excessive-elapsedTime",
			req: mkRequest(t, map[string]string{
				"nonce":       "0",
				"elapsedTime": "1e308",
				"response":    response,
			}),
			err:          challenge.ErrInvalidFormat,
			challengeStr: challengeStr,
		},
		{
			name: "invalid-response",
			req: mkRequest(t, map[string]string{
				"nonce":       "0",
				"elapsedTime": "69",
				"response":    response,
			}),
			err:          challenge.ErrFailed,
			challengeStr: "Tacos are tasty",
		},
	} {
		t.Run(cs.name, func(t *testing.T) {
			lg := slog.With()

			if err := i.Setup(http.NewServeMux()); err != nil {
				t.Fatalf("can't set up server %v", err)
			}

			inp := &challenge.IssueInput{
				Rule: bot,
				Challenge: &challenge.Challenge{
					RandomData: cs.challengeStr,
				},
			}

			if _, err := i.Issue(httptest.NewRecorder(), cs.req, lg, inp); err != nil {
				t.Errorf("can't issue challenge: %v", err)
			}

			if err := i.Validate(cs.req, lg, &challenge.ValidateInput{
				Rule: bot,
				Challenge: &challenge.Challenge{
					RandomData: cs.challengeStr,
				},
			}); !errors.Is(err, cs.err) {
				t.Errorf("got wrong error from Validate, got %v but wanted %v", err, cs.err)
			}
		})
	}
}

func TestLeadingZeroBits(t *testing.T) {
	for _, tc := range []struct {
		sum  []byte
		want int
	}{
		{[]byte{0x80, 0x00}, 0},
		{[]byte{0x01, 0xff}, 7},
		{[]byte{0x00, 0x0f}, 12},
		{[]byte{0x00, 0x00, 0x20}, 18},
		{make([]byte, sha256.Size), 256},
	} {
		if got := leadingZeroBits(tc.sum); got != tc.want {
			t.Errorf("leadingZeroBits(%x) = %d, want %d", tc.sum, got, tc.want)
		}
	}
}

func TestValidateBits(t *testing.T) {
	const challengeStr = "hunter"
	i := &Impl{Algorithm: "fast"}
	lg := slog.With()

	for _, want := range []int{1, 5, 9, 13} {
		nonce, sum := solveBits(challengeStr, want)
		got := leadingZeroBits(sum)
		req := mkRequest(t, map[string]string{
			"nonce":       strconv.Itoa(nonce),
			"elapsedTime": "69",
			"response":    hex.EncodeToString(sum),
		})
		input := func(bits int) *challenge.ValidateInput {
			return &challenge.ValidateInput{
				Rule:      &policy.Bot{Challenge: &config.ChallengeRules{Algorithm: "fast", Difficulty: 64, Bits: bits}},
				Challenge: &challenge.Challenge{RandomData: challengeStr},
			}
		}

		if err := i.Validate(req, lg, input(got)); err != nil {
			t.Errorf("%d zero bits with bits %d: %v", got, got, err)
		}
		if err := i.Validate(req, lg, input(got+1)); !errors.Is(err, challenge.ErrFailed) {
			t.Errorf("%d zero bits with bits %d: got %v, want ErrFailed", got, got+1, err)
		}
	}
}

func solveBits(data string, bits int) (int, []byte) {
	for nonce := 0; ; nonce++ {
		sum := sha256.Sum256([]byte(data + strconv.Itoa(nonce)))
		if leadingZeroBits(sum[:]) >= bits {
			return nonce, sum[:]
		}
	}
}
