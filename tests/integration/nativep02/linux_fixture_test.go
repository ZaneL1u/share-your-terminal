//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestP03LinuxNSSFixture(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
	group := "root:x:0:\ndialout:x:20:\n"
	p, g, e := linuxAccountFixture("501:20", passwd, group)
	if e != nil || !strings.HasPrefix(p, passwd) || g != group || !strings.Contains(p, "syt-native:!:501:20:owned native fixture:/runtime/home:/usr/sbin/nologin\n") {
		t.Fatal("base preservation/non-login mapping contract")
	}
	for _, u := range []string{"0:20", "501:0", "-1:20", "501:20:1", "0501:20", "501:20\n", "65534:20"} {
		if _, _, e := linuxAccountFixture(u, passwd, group); e == nil {
			t.Fatal("unsafe/colliding numeric user accepted")
		}
	}
	if _, _, e := linuxAccountFixture("501:20", "root:credential:0:0:root:/root:/bin/bash\n", group); e == nil {
		t.Fatal("credential password field accepted")
	}
}

// This is a unit check of the fixture shell's failure precedence, not a native
// acceptance engine. The real dispatcher is used by the matrix.
func TestP03LinuxCleanupKeepsNativeFailure(t *testing.T) {
	for _, c := range []struct{ native, clean, want int }{{0, 0, 0}, {33, 0, 33}, {33, 44, 33}, {0, 44, 44}} {
		t.Run(strconv.Itoa(c.native)+"-"+strconv.Itoa(c.clean), func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "cleaned")
			prefix := "go(){ if [ \"$1\" = clean ]; then printf done > \"$P03_CLEAN_MARKER\"; return " + strconv.Itoa(c.clean) + "; fi; return " + strconv.Itoa(c.native) + "; };\n"
			cmd := exec.Command("sh", "-c", prefix+linuxRunScript)
			cmd.Env = append(os.Environ(), "P03_CLEAN_MARKER="+marker)
			e := cmd.Run()
			code := 0
			var exit *exec.ExitError
			if errors.As(e, &exit) {
				code = exit.ExitCode()
			} else if e != nil {
				t.Fatal("shell fixture start failed")
			}
			if code != c.want {
				t.Fatal("original failure precedence changed")
			}
			if _, e := os.Stat(marker); e != nil {
				t.Fatal("cache cleanup skipped")
			}
		})
	}
}

func TestP03ContainerCreationIdentity(t *testing.T) {
	dir := t.TempDir()
	cid := strings.Repeat("a", 64)
	file := filepath.Join(dir, "native.cid")
	if os.WriteFile(file, []byte(cid+"\n"), 0600) != nil {
		t.Fatal("CID fixture failed")
	}
	if got, e := containerID(dir, "native.cid"); e != nil || got != cid {
		t.Fatal("actual CID record rejected")
	}
	for _, raw := range []string{strings.Repeat("A", 64), cid + "extra", cid + " ", ""} {
		os.WriteFile(file, []byte(raw), 0600)
		if _, e := containerID(dir, "native.cid"); e == nil {
			t.Fatal("malformed CID accepted")
		}
	}
	os.Remove(file)
	if os.Symlink(filepath.Join(dir, "target"), file) != nil {
		t.Fatal("symlink fixture failed")
	}
	os.WriteFile(filepath.Join(dir, "target"), []byte(cid), 0600)
	if _, e := containerID(dir, "native.cid"); e == nil {
		t.Fatal("symlink CID accepted")
	}
	parent := t.TempDir()
	owned := filepath.Join(parent, "original")
	os.Mkdir(owned, 0700)
	cleanup := ownedContainerCleanup(owned, "native.cid", "syt-p03-"+strings.Repeat("b", 24))
	os.Rename(owned, filepath.Join(parent, "retained"))
	os.Mkdir(owned, 0700)
	if e := cleanup(); e == nil || e.Error() != "owned container runtime identity changed" {
		t.Fatal("replacement permitted Docker cleanup")
	}
}

func TestP03ContainerAbsenceRejectsOtherFailures(t *testing.T) {
	id := strings.Repeat("a", 64)
	raw := []byte("\nError response from daemon: No such container: " + id + "\n")
	exit := exec.Command("sh", "-c", "exit 1").Run()
	if !containerAbsent(raw, exit, id) {
		t.Fatal("observed absence envelope rejected")
	}
	for _, c := range []struct {
		raw []byte
		err error
		id  string
	}{{raw, nil, id}, {raw, errors.Join(exit, errEvidence), id}, {raw, exit, strings.Repeat("b", 64)}, {[]byte("daemon unavailable"), exit, id}, {append(raw, []byte("extra")...), exit, id}} {
		if containerAbsent(c.raw, c.err, c.id) {
			t.Fatal("non-absence or wrong binding accepted")
		}
	}
}
