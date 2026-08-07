package consent

import (
	"context"
	"testing"
)

func stubSystemLocale(t *testing.T, v string) {
	t.Helper()
	old := systemLocaleFunc
	systemLocaleFunc = func() string { return v }
	t.Cleanup(func() { systemLocaleFunc = old })
}

func clearLocaleEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		t.Setenv(k, "")
	}
}

func TestLocaleLocalOverrideAndFallback(t *testing.T) {
	clearLocaleEnv(t)
	stubSystemLocale(t, "en")
	t.Setenv("LANG", "zh_CN.UTF-8")
	if Locale("auto") != "zh-CN" || Locale("en") != "en" {
		t.Fatal("locale override")
	}
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	if Locale("auto") != "en" {
		t.Fatal("fallback")
	}
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "zh-Hans-CN")
	if Locale("auto") != "zh-CN" {
		t.Fatal("messages precedence")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d, e := PromptFor("zh-CN")(ctx); d != No || e == nil {
		t.Fatal("cancel accepted")
	}
}

// A Chinese OS UI language wins even when the terminal exports an English or
// language-less locale, so the safety warning reaches Chinese readers.
func TestLocaleChineseOnEitherSignal(t *testing.T) {
	for _, tc := range []struct {
		name, env, system, want string
	}{
		{"system zh beats env en", "en_US.UTF-8", "zh-CN", "zh-CN"},
		{"C.UTF-8 does not decide", "C.UTF-8", "zh-CN", "zh-CN"},
		{"POSIX does not decide", "POSIX", "en", "en"},
		{"traditional chinese env", "zh_TW.UTF-8", "en", "zh-CN"},
		{"hong kong env", "zh_HK", "", "zh-CN"},
		{"bare zh", "zh", "", "zh-CN"},
		{"both english", "en_GB.UTF-8", "en", "en"},
		{"nothing known", "", "", "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearLocaleEnv(t)
			stubSystemLocale(t, tc.system)
			t.Setenv("LANG", tc.env)
			if got := Locale("auto"); got != tc.want {
				t.Fatalf("Locale(auto) = %q, want %q", got, tc.want)
			}
			if got := Locale("en"); got != "en" {
				t.Fatalf("explicit en override lost: %q", got)
			}
		})
	}
}

func TestNormalizeLocaleAndAppleLanguages(t *testing.T) {
	for in, want := range map[string]string{
		"zh-Hans-CN": "zh-CN", "zh_CN": "zh-CN", "zh-Hant-TW": "zh-CN", "zh-TW": "zh-CN",
		"en-US": "en", "en_CN": "en", "ja_JP": "en", "": "", "zhx": "en",
	} {
		if got := normalizeLocale(in); got != want {
			t.Fatalf("normalizeLocale(%q) = %q, want %q", in, got, want)
		}
	}
	if got := firstAppleLanguage("(\n    \"zh-Hans-CN\",\n    \"en-CN\"\n)\n"); got != "zh-Hans-CN" {
		t.Fatalf("first AppleLanguages entry %q", got)
	}
	if got := firstAppleLanguage("(\n    en,\n    \"zh-Hans-CN\"\n)\n"); got != "en" {
		t.Fatalf("unquoted AppleLanguages entry %q", got)
	}
	if got := firstAppleLanguage("(\n)\n"); got != "" {
		t.Fatalf("empty AppleLanguages %q", got)
	}
}

func TestSafetyNoticeWording(t *testing.T) {
	zh, en := selectorTextFor("zh-CN").message, selectorTextFor("en").message
	for _, want := range []string{"【安全提示】", "远程控制这台电脑", "运行程序、查看和修改文件", "不会取得管理员权限", "请勿关闭此窗口", "Ctrl-C", "仅对这一次会话有效", "是否允许远程协助？"} {
		if !contains(zh, want) {
			t.Fatalf("zh notice missing %q", want)
		}
	}
	for _, want := range []string{"[Security notice]", "control this computer remotely", "running programs", "administrator rights", "Keep this window open", "Ctrl-C", "only to this session", "Allow remote assistance?"} {
		if !contains(en, want) {
			t.Fatalf("en notice missing %q", want)
		}
	}
	// Removed clutter stays out of the prompt.
	for _, gone := range []string{"诈骗", "Esc", "默认选中"} {
		if contains(zh, gone) {
			t.Fatalf("zh prompt still shows %q", gone)
		}
	}
	zt, et := selectorTextFor("zh-CN"), selectorTextFor("en")
	if zt.yes != "是 YES" || zt.no != "否 NO" || et.yes != "YES" || et.no != "NO" {
		t.Fatalf("choice labels %q/%q %q/%q", zt.yes, zt.no, et.yes, et.no)
	}
}

func TestOperatorNoticeSentence(t *testing.T) {
	zh := selectorTextWith("zh-CN", "本次仅授权 Example Assist（assist.example.com）进行远程协助").message
	if !contains(zh, "你正在允许他人远程控制这台电脑。本次仅授权 Example Assist（assist.example.com）进行远程协助。\r\n") {
		t.Fatalf("zh operator sentence not placed after the first line: %q", zh)
	}
	if got := selectorTextWith("zh-CN", "授权 A 进行远程协助。").message; contains(got, "。。") {
		t.Fatal("trailing full stop duplicated")
	}
	en := selectorTextWith("en", "This session only authorizes Example Assist to assist remotely.").message
	if !contains(en, "remotely. This session only authorizes Example Assist to assist remotely.\r\n") || contains(en, "..") {
		t.Fatalf("en operator sentence %q", en)
	}
	if plain := selectorTextFor("zh-CN").message; !contains(plain, "你正在允许他人远程控制这台电脑。\r\n") {
		t.Fatal("empty notice must leave the first line unchanged")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
