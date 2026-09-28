package p08security

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

func eventLog(change func([]map[string]string) []map[string]string) []byte {
	const pkg = "github.com/ZaneL1u/share-your-terminal/tests/integration"
	events := []map[string]string{{"Action": "start", "Package": pkg}}
	for _, n := range RuntimeNames() {
		events = append(events, map[string]string{"Action": "run", "Package": pkg, "Test": n}, map[string]string{"Action": "pass", "Package": pkg, "Test": n})
	}
	events = append(events, map[string]string{"Action": "pass", "Package": pkg})
	if change != nil {
		events = change(events)
	}
	var b []byte
	for _, e := range events {
		raw, _ := json.Marshal(e)
		b = append(b, raw...)
		b = append(b, '\n')
	}
	return b
}
func TestRuntimeClosedInventory(t *testing.T) {
	if ValidateRuntimeEvents(eventLog(nil)) != nil {
		t.Fatal("positive actual event grammar")
	}
	for _, mutation := range []string{"missing", "duplicate", "skip", "wrong-package", "extra", "package-fail", "zero", "missing-start", "duplicate-start", "unknown-action", "unknown-output-test"} {
		bad := eventLog(func(e []map[string]string) []map[string]string {
			switch mutation {
			case "missing":
				return e[:len(e)-3]
			case "duplicate":
				return append(e, e[1])
			case "skip":
				e[2]["Action"] = "skip"
			case "wrong-package":
				e[2]["Package"] = "untrusted/package"
			case "extra":
				return append(e, map[string]string{"Action": "run", "Package": e[0]["Package"], "Test": "invented"})
			case "package-fail":
				e[len(e)-1]["Action"] = "fail"
			case "missing-start":
				return e[1:]
			case "duplicate-start":
				return append(e, e[0])
			case "unknown-action":
				e[2]["Action"] = "invented"
			case "unknown-output-test":
				return append(e, map[string]string{"Action": "output", "Package": e[0]["Package"], "Test": "invented"})
			case "zero":
				return []map[string]string{e[0], e[len(e)-1]}
			}
			return e
		})
		if ValidateRuntimeEvents(bad) == nil {
			t.Fatal("invalid runtime events accepted", mutation)
		}
	}
	if ValidateRuntimeEvents(append(eventLog(nil), []byte("garbage")...)) == nil {
		t.Fatal("trailing garbage")
	}
}
func TestEvidenceCommandsRemainBounded(t *testing.T) {
	argv := Commands()
	if len(argv) != 5 || !strings.Contains(strings.Join(argv[3], " "), "-fuzztime=30s -parallel=2") || !strings.Contains(strings.Join(argv[4], " "), "@v1.8.0") {
		t.Fatal("fuzz/vulnerability bounds changed")
	}
	for _, a := range argv {
		if len(a) == 0 || a[0] != "go" {
			t.Fatal("external command not prescribed")
		}
	}
}

func TestRawEvidenceClosedInventory(t *testing.T) {
	names := map[string]string{"proof.json": "", "docker.json": "", "browser.json": "", "browser.stdout": "", "browser.stderr": ""}
	for i := 0; i < 5; i++ {
		for _, stream := range []string{"stdout", "stderr"} {
			names[fmt.Sprintf("command-%02d.%s", i, stream)] = ""
		}
	}
	for i := 0; i < 2; i++ {
		for _, stream := range []string{"stdout", "stderr"} {
			names[fmt.Sprintf("docker-stdio-%d.%s", i, stream)] = ""
		}
	}
	if len(names) != 19 || !validEvidenceNames(names) {
		t.Fatal("actual 19-file inventory rejected")
	}
	var original []string
	for name := range names {
		original = append(original, name)
	}
	for _, name := range original {
		delete(names, name)
		if validEvidenceNames(names) {
			t.Fatal("missing raw evidence accepted", name)
		}
		names["substituted.stdout"] = ""
		if validEvidenceNames(names) {
			t.Fatal("substituted raw evidence accepted", name)
		}
		delete(names, "substituted.stdout")
		names[name] = ""
	}
	names["extra.json"] = ""
	if validEvidenceNames(names) {
		t.Fatal("extra raw evidence accepted")
	}
}

func browserState(t *testing.T, raw string) string {
	t.Helper()
	state := filepath.Join(t.TempDir(), "private")
	if controller.PrivateDirectory(state) != nil {
		t.Fatal("private browser state creation failed")
	}
	if controller.WritePrivate(filepath.Join(state, "task-space.json"), []byte(raw)) != nil {
		t.Fatal("private browser binding write failed")
	}
	return state
}

func TestApprovedBrowserSpace(t *testing.T) {
	for _, id := range []int{1, 7, 13, 1<<31 - 1} {
		t.Run(fmt.Sprint(id), func(t *testing.T) {
			state := browserState(t, fmt.Sprintf(`{"space_id":%d}`, id))
			actual, e := LoadBrowserSpace(state)
			if e != nil || actual != id || ValidateBrowserSpace(state, id) != nil {
				t.Fatal("protected approved space rejected")
			}
			if ValidateBrowserSpace(state, 0) == nil || ValidateBrowserSpace(state, id-1) == nil {
				t.Fatal("wrong observed browser space accepted")
			}
		})
	}
	for name, raw := range map[string]string{
		"missing":           `{}`,
		"unknown":           `{"space_id":7,"other":true}`,
		"duplicate":         `{"space_id":7,"space_id":8}`,
		"null-object":       `null`,
		"null-id":           `{"space_id":null}`,
		"zero-user-default": `{"space_id":0}`,
		"negative":          `{"space_id":-1}`,
		"oversize-id":       `{"space_id":2147483648}`,
		"fraction":          `{"space_id":1.5}`,
		"string-id":         `{"space_id":"7"}`,
		"trailing":          `{"space_id":7} {}`,
		"malformed":         `{"space_id":`,
		"oversize-file":     `{"space_id":7}` + strings.Repeat(" ", 4096),
	} {
		t.Run(name, func(t *testing.T) {
			state := browserState(t, raw)
			if _, e := LoadBrowserSpace(state); e == nil || ValidateBrowserSpace(state, 7) == nil {
				t.Fatal("invalid protected browser binding accepted")
			}
		})
	}
	t.Run("absent-file", func(t *testing.T) {
		state := filepath.Join(t.TempDir(), "private")
		if controller.PrivateDirectory(state) != nil {
			t.Fatal("private state creation failed")
		}
		if _, e := LoadBrowserSpace(state); e == nil {
			t.Fatal("absent browser binding accepted")
		}
	})
	for _, state := range []string{"", ".", "relative", "/absolute/../unclean"} {
		if _, e := LoadBrowserSpace(state); e == nil {
			t.Fatal("non-absolute or unclean browser state accepted")
		}
	}
	// POSIX mode and symlink rejection exercise the production private opener.
	// Windows uses its owner/DACL adapter, whose native regressions are separate.
	if runtime.GOOS != "windows" {
		for _, kind := range []string{"file-mode", "directory-mode", "file-symlink", "directory-symlink"} {
			t.Run(kind, func(t *testing.T) {
				state := browserState(t, `{"space_id":7}`)
				path := filepath.Join(state, "task-space.json")
				var e error
				switch kind {
				case "file-mode":
					e = os.Chmod(path, 0644)
				case "directory-mode":
					e = os.Chmod(state, 0755)
				case "file-symlink":
					target := filepath.Join(state, "original.json")
					if e = os.Rename(path, target); e == nil {
						e = os.Symlink(target, path)
					}
				case "directory-symlink":
					link := filepath.Join(filepath.Dir(state), "linked")
					e = os.Symlink(state, link)
					state = link
				}
				if e != nil {
					t.Fatal("unsafe fixture setup failed")
				}
				if _, e := LoadBrowserSpace(state); e == nil {
					t.Fatal("unsafe browser binding accepted")
				}
			})
		}
	}
}
