package config

import "testing"

func TestLanguageDefaultsAndNormalization(t *testing.T) {
	if got := Default().Language; got != "en" {
		t.Fatalf("Default().Language = %q, want en", got)
	}
	cases := map[string]string{
		"":        "en",
		"en":      "en",
		"EN-US":   "en",
		"zh":      "zh-CN",
		"zh-cn":   "zh-CN",
		"zh_CN":   "zh-CN",
		"zh-Hans": "zh-CN",
		"fr":      "en",
	}
	for in, want := range cases {
		if got := NormalizeLanguage(in); got != want {
			t.Errorf("NormalizeLanguage(%q) = %q, want %q", in, got, want)
		}
	}
	if IsSupportedLanguage("fr") {
		t.Fatal("fr should not be a supported language")
	}
	if !IsSupportedLanguage("zh-CN") || !IsSupportedLanguage("en") {
		t.Fatal("en and zh-CN must be supported")
	}
}
