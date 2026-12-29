package consent

import (
	"context"
	"github.com/ZaneL1u/share-your-terminal/internal/project"
	"os"
	"strings"
)

// Locale selects the explicit local override; otherwise Simplified Chinese
// when either the local environment (LC_ALL, LC_MESSAGES, LANG; first value
// that names a language) or the OS UI language is Chinese, else en. Chinese
// wins on either signal so a Chinese-reading user never meets the safety
// warning in a language they may not read. Remote data never enters this.
func Locale(override string) string { return ResolveLocale(override, os.Getenv) }

// ResolveLocale applies the Locale rule to an explicit environment lookup, so
// a parent can predict what a child process started with that environment
// will choose on this host.
func ResolveLocale(override string, getenv func(string) string) string {
	if override == "zh-CN" || override == "en" {
		return override
	}
	if envLocale(getenv) == "zh-CN" || systemLocaleFunc() == "zh-CN" {
		return "zh-CN"
	}
	return "en"
}

// systemLocaleFunc is replaced in tests so results do not depend on the host.
var systemLocaleFunc = systemLocale

// envLocale returns the first locale variable that names a language. C and
// POSIX (including C.UTF-8) name no language, so they do not decide.
func envLocale(getenv func(string) string) string {
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		v := getenv(key)
		if v == "" || !namesLanguage(v) {
			continue
		}
		return normalizeLocale(v)
	}
	return ""
}

// firstAppleLanguage returns the primary entry of `defaults read -g
// AppleLanguages`, whose output is a property-list array such as
// ("zh-Hans-CN", "en-CN").
func firstAppleLanguage(out string) string {
	for _, line := range strings.Split(out, "\n") {
		v := strings.Trim(strings.TrimSpace(line), "\",()")
		if v != "" {
			return v
		}
	}
	return ""
}

func namesLanguage(v string) bool {
	base := strings.ToUpper(strings.SplitN(v, ".", 2)[0])
	return base != "C" && base != "POSIX"
}

// normalizeLocale maps any Chinese tag (zh, zh-CN, zh-Hans, zh-TW, zh-HK...)
// to the one Chinese wording; everything else is en. Empty stays empty.
func normalizeLocale(v string) string {
	v = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(v, "_", "-")))
	if v == "" {
		return ""
	}
	if v == "zh" || strings.HasPrefix(v, "zh-") || strings.HasPrefix(v, "zh.") {
		return "zh-CN"
	}
	return "en"
}

// PromptFor returns a process-local prompt with an immutable language choice
// and no operator authorization sentence. See PromptWithNotice.
func PromptFor(locale string) Prompt { return PromptWithNotice(locale, "") }

// PromptWithNotice shows the arrow-key YES/NO selector on the local terminal
// (never process stdin). YES is listed first and initially selected (user
// decision 2026-12-04): Left/Right/h/l/Tab toggle, Enter commits the current
// choice, and Esc, q, Ctrl-C, Ctrl-D/EOF refuse. notice is the already
// validated operator sentence naming who is authorized; empty omits it. No
// terminal or no raw mode refuses with ErrNoTerminal; see NoTerminalHint.
func PromptWithNotice(locale, notice string) Prompt {
	text := selectorTextWith(locale, notice)
	return func(ctx context.Context) (Decision, error) {
		return selectDecision(ctx, text, defaultSelectorAccess())
	}
}

func selectorTextFor(locale string) selectorText { return selectorTextWith(locale, "") }

// selectorTextWith builds the fixed local wording around the optional operator
// sentence. The sentence never replaces the description of what the helper
// can do or how to stop.
func selectorTextWith(locale, notice string) selectorText {
	if locale == "zh-CN" {
		authorized := ""
		if notice != "" {
			authorized = strings.TrimRight(notice, "。.") + "。"
		}
		return selectorText{
			message: "【安全提示】\r\n" +
				"你正在允许他人远程控制这台电脑。" + authorized + "\r\n" +
				"同意后，对方能以你当前的账号操作这台电脑，包括运行程序、查看和修改文件；本命令不会取得管理员权限。\r\n" +
				"协助过程中请勿关闭此窗口；协助结束后，关闭窗口或按 Ctrl-C 即可断开。\r\n" +
				"本次授权仅对这一次会话有效，断开后立即收回。\r\n" +
				"开源、可审计：" + project.RepoURL + "（觉得有帮助欢迎点个 Star）\r\n" +
				"\r\n" +
				"是否允许远程协助？（←/→ 选择，回车确认）\r\n",
			yes: "是 YES", no: "否 NO", initial: Yes, locale: locale, notice: notice,
		}
	}
	authorized := ""
	if notice != "" {
		authorized = " " + strings.TrimRight(notice, "。.") + "."
	}
	return selectorText{
		message: "[Security notice]\r\n" +
			"You are allowing someone else to control this computer remotely." + authorized + "\r\n" +
			"Once you agree, they can operate this computer as your current account, including running programs and viewing or changing files; this command does not obtain administrator rights.\r\n" +
			"Keep this window open while they help. When finished, close the window or press Ctrl-C to disconnect.\r\n" +
			"This permission applies only to this session and is revoked as soon as it ends.\r\n" +
			"Open source and auditable: " + project.RepoURL + " (find it useful? give it a star)\r\n" +
			"\r\n" +
			"Allow remote assistance? (Left/Right to choose, Enter to confirm)\r\n",
		yes: "YES", no: "NO", initial: Yes, locale: "en", notice: notice,
	}
}

// NoTerminalHint is the local diagnostic shown when the selector refused
// because no interactive terminal was available.
func NoTerminalHint(locale string) string {
	if locale == "zh-CN" {
		return "share-your-terminal: 没有可交互的终端，无法确认，已拒绝；如确定允许，请加 --yes 重新启动\n"
	}
	return "share-your-terminal: no interactive terminal for consent, so access was refused; to consent at launch, rerun with --yes\n"
}
