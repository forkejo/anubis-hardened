package lib

import (
	"testing"

	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
	"github.com/golang-jwt/jwt/v5"
)

func TestPassIsStronger(t *testing.T) {
	pow := func(name string, difficulty, bits int) policy.Bot {
		return policy.Bot{Name: name, Action: config.RuleChallenge, Challenge: &config.ChallengeRules{Algorithm: "fast", Difficulty: difficulty, Bits: bits}}
	}
	normal, high, extreme := pow("normal", 4, 0), pow("high", 4, 18), pow("extreme", 4, 19)
	other := policy.Bot{Name: "other", Action: config.RuleChallenge, Challenge: &config.ChallengeRules{Algorithm: "metarefresh", Difficulty: 4}}
	s := &Server{policy: &policy.ParsedConfig{Bots: []policy.Bot{extreme, high, normal, other}}}
	pass := func(from policy.Bot) jwt.MapClaims {
		return jwt.MapClaims{"policyRule": from.Hash(), "zeroBits": float64(from.Challenge.ZeroBits())}
	}

	for _, tc := range []struct {
		name   string
		claims jwt.MapClaims
		from   policy.Bot
		at     policy.Bot
		want   bool
	}{
		{"extreme at high", pass(extreme), extreme, high, true},
		{"extreme at normal", pass(extreme), extreme, normal, true},
		{"high at normal", pass(high), high, normal, true},
		{"normal at high", pass(normal), normal, high, false},
		{"high at extreme", pass(high), high, extreme, false},
		{"no zeroBits claim", jwt.MapClaims{"policyRule": extreme.Hash()}, extreme, normal, false},
		{"a rule from elsewhere", jwt.MapClaims{"policyRule": "gone", "zeroBits": float64(64)}, policy.Bot{Name: "gone"}, normal, false},
		{"a pass from a rule without proof of work", jwt.MapClaims{"policyRule": other.Hash(), "zeroBits": float64(64)}, other, normal, false},
		{"at a rule without proof of work", pass(extreme), extreme, other, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policyRule, _ := tc.claims["policyRule"].(string)
			at := tc.at
			if got := s.passIsStronger(tc.claims, policyRule, &at); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
