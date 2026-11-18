package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// pricingSettingKey holds the operator-configured token prices. All amounts are
// USD per million tokens. Nothing is billed by NEMESIS itself; this only turns
// the existing llm_usage ledger into an estimate.
const pricingSettingKey = "llm_pricing"

// TokenPrice is one profile's per-million-token rates. Zero means unknown.
type TokenPrice struct {
	Input      float64 `json:"input"`
	Output     float64 `json:"output"`
	CacheRead  float64 `json:"cache_read"`
	CacheWrite float64 `json:"cache_write"`
}

// PricingConfig maps profile names to rates, with a fallback default. Pricing is
// per profile (not per model) because the usage aggregates are grouped by
// profile_name; a profile pins exactly one model in practice.
type PricingConfig struct {
	Default  TokenPrice            `json:"default"`
	Profiles map[string]TokenPrice `json:"profiles"`
}

func (p PricingConfig) forProfile(name string) TokenPrice {
	if tp, ok := p.Profiles[name]; ok {
		return tp
	}
	return p.Default
}

func (p PricingConfig) configured() bool {
	if p.Default != (TokenPrice{}) {
		return true
	}
	for _, tp := range p.Profiles {
		if tp != (TokenPrice{}) {
			return true
		}
	}
	return false
}

func (p *PricingConfig) normalize() error {
	check := func(where string, tp TokenPrice) error {
		for name, v := range map[string]float64{
			"input": tp.Input, "output": tp.Output, "cache_read": tp.CacheRead, "cache_write": tp.CacheWrite,
		} {
			if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) || v > 1e7 {
				return fmt.Errorf("%s.%s 必须是 0–1e7 之间的数字", where, name)
			}
		}
		return nil
	}
	if err := check("default", p.Default); err != nil {
		return err
	}
	if len(p.Profiles) > 200 {
		return errors.New("profiles 不能超过 200 条")
	}
	for name, tp := range p.Profiles {
		if strings.TrimSpace(name) == "" || len(name) > 128 {
			return errors.New("profile 名称不能为空且不超过 128 字符")
		}
		if err := check("profiles."+name, tp); err != nil {
			return err
		}
	}
	if p.Profiles == nil {
		p.Profiles = map[string]TokenPrice{}
	}
	return nil
}

func (s *Server) tokenPricing() PricingConfig {
	var cfg PricingConfig
	if s.m == nil || s.m.pg == nil {
		return PricingConfig{Profiles: map[string]TokenPrice{}}
	}
	if raw, ok, err := s.m.pg.GetSetting(pricingSettingKey); err == nil && ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]TokenPrice{}
	}
	return cfg
}

// GET /api/tokens/pricing — the configured rates (empty object when unset).
func (s *Server) getTokenPricing(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.tokenPricing())
}

// PUT /api/tokens/pricing — validate and persist the rates.
func (s *Server) putTokenPricing(w http.ResponseWriter, r *http.Request) {
	var cfg PricingConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, 400, "请求格式错误: "+err.Error())
		return
	}
	if err := cfg.normalize(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.m.pg.SetSetting(pricingSettingKey, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cfg)
}

// estimateCosts converts the token aggregates into USD using the configured
// prices. Rounding to micro-dollars keeps the JSON readable.
func estimateCosts(rows []db.ProfileUsage, cfg PricingConfig) (total float64, byProfile []map[string]any) {
	byProfile = make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		tp := cfg.forProfile(row.ProfileName)
		cost := (float64(row.InputTokens)*tp.Input +
			float64(row.OutputTokens)*tp.Output +
			float64(row.CacheReadTokens)*tp.CacheRead +
			float64(row.CacheWriteTokens)*tp.CacheWrite) / 1e6
		cost = math.Round(cost*1e6) / 1e6
		total += cost
		byProfile = append(byProfile, map[string]any{
			"profile_name": row.ProfileName,
			"cost_usd":     cost,
		})
	}
	return math.Round(total*1e6) / 1e6, byProfile
}
