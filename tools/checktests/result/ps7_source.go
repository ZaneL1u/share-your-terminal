package result

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// PS7Consumption identifies the actual producer separately from its consumer.
// Equivalent-source acceptance is a development choice, never CI execution of
// the consumer commit. Both complete immutable trees and live files are checked.
type PS7Consumption struct {
	Mode                 string `json:"mode"`
	ProducerCommit       string `json:"producer_commit"`
	ConsumerCommit       string `json:"consumer_commit"`
	ProducerTree         string `json:"producer_tree"`
	ConsumerTree         string `json:"consumer_tree"`
	Files                int    `json:"files"`
	ProducerSourceSHA256 string `json:"producer_source_sha256"`
	ConsumerSourceSHA256 string `json:"consumer_source_sha256"`
}

func ps7Git(root string, args ...string) ([]byte, error) {
	c := exec.Command("git", append([]string{"--no-replace-objects", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false"}, args...)...)
	c.Dir = root
	b, e := c.Output()
	if e != nil {
		return nil, errors.New("P03-PS7 immutable source object unavailable")
	}
	return b, nil
}

func ps7ObjectSource(root, commit string) (PS7Source, string, error) {
	s := PS7Source{SchemaVersion: 1, Commit: commit}
	bad := errors.New("P03-PS7 invalid producer commit or full source tree")
	if !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(commit) {
		return s, "", bad
	}
	resolved, e := ps7Git(root, "rev-parse", "--verify", commit+"^{commit}")
	if e != nil || strings.TrimSpace(string(resolved)) != commit {
		return s, "", bad
	}
	tree, e := ps7Git(root, "rev-parse", "--verify", commit+"^{tree}")
	if e != nil {
		return s, "", e
	}
	raw, e := ps7Git(root, "ls-tree", "--full-tree", "-r", "-z", commit)
	if e != nil {
		return s, "", e
	}
	for _, line := range bytes.Split(raw, []byte{0}) {
		if len(line) == 0 {
			continue
		}
		header, path, ok := strings.Cut(string(line), "\t")
		fields := strings.Fields(header)
		if !ok || len(fields) != 3 || fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") {
			return s, "", bad
		}
		content, e := ps7Git(root, "cat-file", "blob", fields[2])
		if e != nil {
			return s, "", e
		}
		s.Files = append(s.Files, PS7File{Path: path, SHA256: PS7Digest(content)})
	}
	// ls-tree sorts by Git tree ordering; the proof inventory is path sorted.
	sort.Slice(s.Files, func(i, j int) bool { return s.Files[i].Path < s.Files[j].Path })
	return s, strings.TrimSpace(string(tree)), nil
}

// ValidatePS7Consumption preserves all producer fields, including its source
// digests. The strict proof validator always receives the producer object;
// equivalence is checked independently against the clean live consumer.
func ValidatePS7Consumption(root string, p PS7Proof, current PS7Source, allowEquivalent bool) (PS7Consumption, error) {
	out := PS7Consumption{Mode: "strict", ProducerCommit: p.Commit, ConsumerCommit: current.Commit, ProducerSourceSHA256: p.SourceBeforeSHA256, ConsumerSourceSHA256: PS7SourceDigest(current)}
	if allowEquivalent {
		out.Mode = "equivalent-source"
	}
	if e := ps7RequireRoot(root); e != nil {
		return out, e
	}
	bad := errors.New("P03-PS7 source not clean or not equivalent to immutable producer")
	status, e := ps7Git(root, "status", "--porcelain=v1", "--untracked-files=all")
	if e != nil || len(status) != 0 {
		return out, bad
	}
	producer, pt, e := ps7ObjectSource(root, p.Commit)
	if e != nil {
		return out, e
	}
	consumer, ct, e := ps7ObjectSource(root, current.Commit)
	if e != nil {
		return out, e
	}
	out.ProducerTree = pt
	out.ConsumerTree = ct
	out.Files = len(producer.Files)
	if !allowEquivalent && p.Commit != current.Commit {
		return out, bad
	}
	if e = ps7LiveModes(root, current.Commit); e != nil {
		return out, e
	}
	if pt != ct || PS7SourceDigest(consumer) != PS7SourceDigest(current) || !samePS7Files(producer.Files, current.Files) {
		return out, bad
	}
	if e = ValidatePS7Proof(p, producer); e != nil {
		return out, e
	}
	return out, nil
}

func samePS7Files(a, b []PS7File) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func ps7LiveModes(root, commit string) error {
	if runtime.GOOS == "windows" {
		return nil
	} // Git file modes are checked by full trees; Windows has no Unix execute bit.
	raw, e := ps7Git(root, "ls-tree", "--full-tree", "-r", "-z", commit)
	if e != nil {
		return e
	}
	for _, line := range bytes.Split(raw, []byte{0}) {
		if len(line) == 0 {
			continue
		}
		header, path, ok := strings.Cut(string(line), "\t")
		fields := strings.Fields(header)
		if !ok || len(fields) != 3 {
			return errors.New("P03-PS7 invalid file mode inventory")
		}
		info, e := os.Lstat(filepath.Join(root, filepath.FromSlash(path)))
		if e != nil || !info.Mode().IsRegular() || (info.Mode().Perm()&0111 != 0) != (fields[0] == "100755") {
			return errors.New("P03-PS7 live source file mode differs")
		}
	}
	return nil
}

// PS7FreezeClean binds a clean live inventory to its exact immutable commit.
func PS7FreezeClean(root string) (PS7Source, error) {
	s, e := PS7Freeze(root)
	if e != nil {
		return s, e
	}
	status, e := ps7Git(root, "status", "--porcelain=v1", "--untracked-files=all")
	if e != nil || len(status) != 0 {
		return s, errors.New("P03-PS7 producer source not clean")
	}
	obj, _, e := ps7ObjectSource(root, s.Commit)
	if e != nil {
		return s, e
	}
	if PS7SourceDigest(obj) != PS7SourceDigest(s) {
		return s, errors.New("P03-PS7 producer source differs from commit")
	}
	return s, ps7LiveModes(root, s.Commit)
}

// Source operands must name the checkout root. Git inventory commands otherwise
// interpret paths relative to the caller and can silently omit sibling source.
func ps7RequireRoot(root string) error {
	prefix, e := ps7Git(root, "rev-parse", "--show-prefix")
	if e != nil || strings.TrimSpace(string(prefix)) != "" {
		return errors.New("P03-PS7 source must be a repository root")
	}
	return nil
}
