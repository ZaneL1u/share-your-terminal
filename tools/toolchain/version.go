// Package toolchain provides the engineering toolchain contract.
package toolchain

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var patchVersion = regexp.MustCompile(`^1\.[0-9]+\.[0-9]+$`)

// ParseVersion reads the single exact patch directive; go.mod is authoritative.
func ParseVersion(data []byte) (string, error) {
	version := ""
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "go" {
			continue
		}
		if version != "" || len(fields) != 2 || !patchVersion.MatchString(fields[1]) {
			return "", fmt.Errorf("invalid Go patch directive")
		}
		version = fields[1]
	}
	if version == "" {
		return "", fmt.Errorf("missing Go patch directive")
	}
	return version, nil
}

// Version returns the source-bound patch from the repository containing cwd.
// Engineering commands run from their frozen source, never from host Go state.
func Version() string {
	root, err := os.Getwd()
	if err != nil {
		panic("source Go directive unavailable")
	}
	for {
		data, err := os.ReadFile(filepath.Join(root, "go.mod"))
		if err == nil {
			version, err := ParseVersion(data)
			if err != nil {
				panic("source Go directive invalid")
			}
			return version
		}
		parent := filepath.Dir(root)
		if parent == root {
			panic("source Go directive unavailable")
		}
		root = parent
	}
}

// Name is the exact GOTOOLCHAIN selector from the authoritative source.
func Name() string { return "go" + Version() }

// Matches rejects wrong patch, OS, architecture and decorated version output.
func Matches(output, osName, arch string) bool {
	return strings.TrimSpace(output) == "go version "+Name()+" "+osName+"/"+arch
}
