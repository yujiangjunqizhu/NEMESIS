package server

import (
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

func TestEstimateCostsUsesProfileOverride(t *testing.T) {
	rows := []db.ProfileUsage{
		{ProfileName: "p1", InputTokens: 1_000_000, OutputTokens: 500_000, CacheReadTokens: 2_000_000},
		{ProfileName: "unknown", InputTokens: 1_000_000},
	}
	cfg := PricingConfig{
		Default: TokenPrice{Input: 3, Output: 15, CacheRead: 0.5, CacheWrite: 1},
		Profiles: map[string]TokenPrice{
			"p1": {Input: 10, Output: 20, CacheRead: 1, CacheWrite: 2},
		},
	}
	// p1: 1*10 + 0.5*20 + 2*1 = 22
	// unknown: 1*3 = 3
	total, byProfile := estimateCosts(rows, cfg)
	if total != 25 {
		t.Fatalf("total=%v, want 25", total)
	}
	if len(byProfile) != 2 {
		t.Fatalf("byProfile=%#v", byProfile)
	}
	if got := byProfile[0]["cost_usd"]; got != 22.0 {
		t.Fatalf("p1 cost=%v, want 22", got)
	}
	if got := byProfile[1]["cost_usd"]; got != 3.0 {
		t.Fatalf("fallback cost=%v, want 3", got)
	}
}

func TestPricingNormalizeRejectsBadRates(t *testing.T) {
	cfg := PricingConfig{
		Default:  TokenPrice{Input: -1},
		Profiles: map[string]TokenPrice{},
	}
	if err := cfg.normalize(); err == nil {
		t.Fatal("negative rate must be rejected")
	}

	cfg = PricingConfig{Profiles: map[string]TokenPrice{"": {Input: 1}}}
	if err := cfg.normalize(); err == nil {
		t.Fatal("empty profile name must be rejected")
	}

	cfg = PricingConfig{}
	if err := cfg.normalize(); err != nil {
		t.Fatalf("empty config should normalize: %v", err)
	}
	if cfg.Profiles == nil {
		t.Fatal("profiles map should be initialized")
	}
}

func TestPricingConfigured(t *testing.T) {
	if (PricingConfig{}).configured() {
		t.Fatal("zero pricing must not count as configured")
	}
	if !(PricingConfig{Default: TokenPrice{Input: 1}}).configured() {
		t.Fatal("default rate should count as configured")
	}
}
