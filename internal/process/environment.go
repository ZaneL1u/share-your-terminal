package process

import (
	"runtime"
	"sort"
	"strings"
)

func processEnvironment(base, extra []string) []string {
	values := make(map[string]string, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, s := range list {
			k, _, ok := strings.Cut(s, "=")
			if !ok {
				continue
			}
			if runtime.GOOS == "windows" {
				k = strings.ToUpper(k)
			}
			values[k] = s
		}
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, values[k])
	}
	return out
}

// launchEnvironment snapshots target-local policy before shell default selection.
// A PS7 parent can supply a module path PS5 cannot use for its own modules.
// Only a default shell with nil/inherited Environment gets a child copy without
// that key: PS5 then builds its native path. Explicit callers and Request.Env
// retain control; the parent and machine environment are never changed.
func launchEnvironment(base, inherited []string, shell string) []string {
	normalize := runtime.GOOS == "windows" && base == nil && shell == ""
	if base == nil {
		base = inherited
	}
	out := make([]string, 0, len(base))
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		if normalize && strings.EqualFold(key, "PSModulePath") {
			continue
		}
		out = append(out, entry)
	}
	return out
}
