package cli

import "regexp"

// VersionSymbol is the linker symbol the release candidate builder sets with
// -ldflags -X. Source development builds leave it empty and report "dev".
const VersionSymbol = "github.com/ZaneL1u/share-your-terminal/internal/cli.buildVersion"

var buildVersion string

// releaseVersion mirrors release.ValidVersion without importing release code.
var releaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9][a-z0-9.-]*)?$`)

// BuildVersion reports the linked release version, "dev" for an unversioned
// source build, and false for a malformed linked value.
func BuildVersion() (string, bool) {
	return linkedVersion(buildVersion)
}

func linkedVersion(v string) (string, bool) {
	if v == "" {
		return "dev", true
	}
	if len(v) > 128 || !releaseVersion.MatchString(v) {
		return "", false
	}
	for i := 1; i < len(v); i++ {
		if v[i-1] == '.' && v[i] == '.' {
			return "", false
		}
	}
	return v, true
}
