package detect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/zricethezav/gitleaks/v8/config"
)

// thaiCase is one entry of testdata/thai/cases.json, shared verbatim with the
// betterleaks fork so both forks prove the same Thai rule behaviour.
type thaiCase struct {
	Pack   string  `json:"pack"` // "secrets" (default config) or "pii" (config/thai-pii.toml)
	Rule   string  `json:"rule"`
	Name   string  `json:"name"`
	Input  string  `json:"input"`
	Secret *string `json:"secret"` // nil = rule must not fire
}

func loadThaiDetector(t *testing.T, pack string) *Detector {
	t.Helper()
	viper.Reset()
	viper.SetConfigType("toml")
	var err error
	if pack == "pii" {
		viper.SetConfigFile("../config/thai-pii.toml")
		err = viper.ReadInConfig()
	} else {
		err = viper.ReadConfig(strings.NewReader(config.DefaultConfig))
	}
	if err != nil {
		t.Fatal(err)
	}
	var vc config.ViperConfig
	if err := viper.Unmarshal(&vc); err != nil {
		t.Fatal(err)
	}
	cfg, err := vc.Translate()
	if err != nil {
		t.Fatal(err)
	}
	return NewDetector(cfg)
}

func TestThaiRulePack(t *testing.T) {
	raw, err := os.ReadFile("../testdata/thai/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []thaiCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	detectors := map[string]*Detector{"secrets": loadThaiDetector(t, "secrets"), "pii": loadThaiDetector(t, "pii")}
	for _, pack := range []string{"secrets", "pii"} {
		for _, id := range ruleIDs(cases, pack) {
			if _, ok := detectors[pack].Config.Rules[id]; !ok {
				t.Errorf("rule %q missing from %s config", id, pack)
			}
		}
	}
	for _, tc := range cases {
		t.Run(tc.Rule+"/"+tc.Name, func(t *testing.T) {
			var got []string
			for _, f := range detectors[tc.Pack].DetectString(tc.Input) {
				if f.RuleID == tc.Rule {
					got = append(got, f.Secret)
				}
			}
			switch {
			case tc.Secret == nil && len(got) > 0:
				t.Errorf("false positive: %q", got)
			case tc.Secret != nil && (len(got) != 1 || got[0] != *tc.Secret):
				t.Errorf("want [%q], got %q", *tc.Secret, got)
			}
		})
	}
}

// Thai prose, i18n files and percent-encoded Thai URLs must not produce any
// finding, even with every rule (upstream + Thai + PII) enabled.
func TestThaiProseNoFindings(t *testing.T) {
	d := loadThaiDetector(t, "pii")
	files, _ := filepath.Glob("../testdata/thai/prose/*")
	if len(files) == 0 {
		t.Fatal("no prose fixtures")
	}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range d.DetectString(string(b)) {
			t.Errorf("%s: unexpected %s finding %q", filepath.Base(p), f.RuleID, f.Secret)
		}
	}
}

func TestThaiNationalIDChecksum(t *testing.T) {
	for in, want := range map[string]bool{
		"1101700230708": true, "3-1005-00123-45-8": true, "1700000000002": true,
		"1101700230709": false, "110170023070": false, "abc": false,
	} {
		if got := validThaiNationalID(in); got != want {
			t.Errorf("validThaiNationalID(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestShannonEntropyCountsRunes(t *testing.T) {
	// two distinct runes, equal frequency -> exactly 1 bit, for ASCII and Thai alike
	for _, s := range []string{"abab", "กขกข"} {
		if got := shannonEntropy(s); got != 1 {
			t.Errorf("shannonEntropy(%q) = %v, want 1", s, got)
		}
	}
}

func ruleIDs(cases []thaiCase, pack string) []string {
	seen := map[string]bool{}
	var ids []string
	for _, c := range cases {
		if c.Pack == pack && !seen[c.Rule] {
			seen[c.Rule] = true
			ids = append(ids, c.Rule)
		}
	}
	return ids
}
