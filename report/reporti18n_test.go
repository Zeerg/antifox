package report

import "testing"

func TestNormLocale(t *testing.T) {
	for in, want := range map[string]string{
		"":           "en-US",
		"en-US":      "en-US",
		"en":         "en-US",
		"en-AU":      "en-US",
		"ja":         "en-US",
		"zh-CN":      "zh-CN",
		" zh_cn ":    "zh-CN",
		"zh":         "zh-CN",
		"zh-Hans-CN": "zh-CN",
		"zh-HK":      "zh-CN",
		"cn":         "zh-CN",
		"zh-TW":      "zh-TW",
		"zh_TW":      "zh-TW",
		"zh-Hant":    "zh-TW",
	} {
		if got := normLocale(in); got != want {
			t.Errorf("normLocale(%q) = %q, want %q", in, got, want)
		}
	}
}
