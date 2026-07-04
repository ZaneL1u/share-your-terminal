// Package project holds fixed facts about this open-source project that the
// local screens show, such as where its source can be audited.
package project

// RepoURL is the public source repository the target screens link to.
const RepoURL = "https://github.com/ZaneL1u/share-your-terminal"

// Footer returns the localized footer that names the open-source, auditable
// project and asks for a star, choosing the longest form that fits width
// cells under measure. The URL is always the whole RepoURL or absent.
func Footer(language string, width int, measure func(string) int) (before, url, after string) {
	type form struct{ before, after string }
	forms := []form{
		{"你正在运行的是开源、可审计的 share-your-terminal · ", " · 觉得有帮助？欢迎点个 Star"},
		{"开源、可审计 · ", " · 欢迎 Star"},
		{"", ""},
	}
	if language != "zh-CN" {
		forms = []form{
			{"You are running share-your-terminal, open source and auditable · ", " · Find it useful? Give it a star"},
			{"Open source, auditable · ", " · Stars welcome"},
			{"", ""},
		}
	}
	for _, f := range forms {
		if measure(f.before+RepoURL+f.after) <= width {
			return f.before, RepoURL, f.after
		}
	}
	return "", "", ""
}
