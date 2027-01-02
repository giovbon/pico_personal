package config

import "testing"

func TestContextTokens(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    int
		invalid bool
	}{
		{"", 0, false}, {"0", 0, false}, {"8192", 8192, false}, {"-1", 0, true}, {"8193", 0, true}, {"abc", 0, true},
	} {
		t.Setenv("PICO_PERSONAL_CONTEXT_TOKENS", tc.value)
		cfg, err := Load()
		if (err != nil) != tc.invalid || cfg.ContextTokens != tc.want {
			t.Errorf("budget %q: %d %v", tc.value, cfg.ContextTokens, err)
		}
	}
}
