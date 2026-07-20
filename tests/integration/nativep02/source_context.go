package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	checkresult "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

// nativeFrozenContext owns only its fresh external workspace. Cleanup checks
// identities and refuses replacements; it never removes another report.
type nativeFrozenContext struct {
	root, dir, file, output       string
	context                       checkresult.FrozenContext
	settings                      []string
	dirInfo, fileInfo, outputInfo os.FileInfo
	pin                           *os.Root
	removeOutput                  func() error
}

func newNativeFrozenContext(root string, m manifest) (*nativeFrozenContext, error) {
	if _, present, e := checkresult.FrozenSettings(os.Environ()); e != nil || present {
		return nil, errEvidence
	}
	root, e := filepath.Abs(root)
	if e != nil || verify(root, m) != nil || rejectExtraSource(root, m) != nil {
		return nil, errEvidence
	}
	c := checkresult.FrozenContext{Version: 1, Phase: manifestPhase(m), Commit: m.Commit, Dirty: m.Dirty, Source: digest(manifestBytes(m)), Root: root}
	for _, f := range m.Files {
		info, e := os.Lstat(filepath.Join(root, filepath.FromSlash(f.Path)))
		if e != nil || !noReparse(filepath.Join(root, filepath.FromSlash(f.Path))) {
			return nil, errEvidence
		}
		c.Files = append(c.Files, checkresult.FrozenFile{Path: f.Path, SHA256: f.SHA256, Size: info.Size(), Mode: uint32(info.Mode().Perm())})
	}
	c.Inventory = checkresult.FrozenInventoryDigest(c.Files)
	raw, e := checkresult.EncodeFrozenContext(c)
	if e != nil {
		return nil, errEvidence
	}
	dir, e := privateNativeContextDirectory(root)
	if e != nil {
		return nil, e
	}
	n := &nativeFrozenContext{root: root, dir: dir, file: filepath.Join(dir, "source.json"), output: filepath.Join(dir, "output"), context: c}
	n.dirInfo, e = nativeContextIdentity(dir)
	if e != nil {
		return nil, errEvidence
	}
	n.pin, e = os.OpenRoot(dir)
	if e != nil {
		return nil, errEvidence
	}
	if e = controller.PrivateDirectory(n.output); e != nil {
		_ = n.close()
		return nil, e
	}
	n.outputInfo, _ = nativeContextIdentity(n.output)
	n.removeOutput = ownedRemoval(n.output)
	if e = controller.WritePrivateEvidence(n.file, raw); e != nil {
		_ = n.close()
		return nil, e
	}
	n.fileInfo, _ = nativeContextIdentity(n.file)
	n.settings = checkresult.FrozenEnvironment(n.file, raw, c)
	if n.verify() != nil {
		_ = n.close()
		return nil, errEvidence
	}
	return n, nil
}
func (n *nativeFrozenContext) verify() error {
	_, explicit, e := checkresult.FrozenSourceFromEnvironment(n.root, n.settings)
	if !explicit || e != nil {
		return errEvidence
	}
	return nil
}
func (n *nativeFrozenContext) environment(env []string) ([]string, error) {
	if _, present, e := checkresult.FrozenSettings(env); e != nil || present {
		return nil, errEvidence
	}
	out := []string{}
	for _, entry := range env {
		k, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(k, "SA_VERIFY_OUTPUT_DIR") || strings.EqualFold(k, "PWD") {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, n.settings...)
	// Go preserves a logical working-directory alias only when PWD names
	// the actual directory. Bind it here, before the final environment hash;
	// consumers still reject a different actual child working directory.
	out = append(out, "SA_VERIFY_OUTPUT_DIR="+n.output, "PWD="+n.root)
	return out, nil
}
func (n *nativeFrozenContext) close() error {
	if n.pin != nil {
		defer func() {
			if n.pin != nil {
				_ = n.pin.Close()
				n.pin = nil
			}
		}()
	}
	current, e := os.Lstat(n.dir)
	if e != nil || n.dirInfo == nil || !os.SameFile(n.dirInfo, current) || controller.CheckDirectory(n.dir) != nil {
		return errEvidence
	}
	// The output subtree belongs to running children and is removed only through
	// its original pinned identity. All children have joined before this defer.
	var joined error
	if n.outputInfo != nil {
		current, e = os.Lstat(n.output)
		if e != nil || !os.SameFile(n.outputInfo, current) || controller.CheckDirectory(n.output) != nil {
			joined = errEvidence
		} else {
			joined = errors.Join(joined, n.removeOutput())
		}
	}
	if n.fileInfo != nil {
		current, e = n.pin.Lstat(filepath.Base(n.file))
		if e != nil || !os.SameFile(n.fileInfo, current) {
			joined = errors.Join(joined, errEvidence)
		} else {
			if _, e = controller.ReadPrivateEvidence(n.file); e != nil {
				joined = errors.Join(joined, errEvidence)
			} else {
				current, e = n.pin.Lstat(filepath.Base(n.file))
				if e != nil || !os.SameFile(n.fileInfo, current) {
					joined = errors.Join(joined, errEvidence)
				} else {
					joined = errors.Join(joined, n.pin.Remove(filepath.Base(n.file)))
				}
			}
		}
	}
	if joined != nil {
		return joined
	}
	current, e = os.Lstat(n.dir)
	if e != nil || !os.SameFile(n.dirInfo, current) {
		return errEvidence
	}
	if n.pin != nil {
		e = n.pin.Close()
		n.pin = nil
		if e != nil {
			return errEvidence
		}
	}
	return os.Remove(n.dir)
}

// Capture IDs through an actual handle: Windows Lstat may defer file-ID lookup.
func nativeContextIdentity(path string) (os.FileInfo, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, errEvidence
	}
	info, e := f.Stat()
	return info, errors.Join(e, f.Close())
}

func privateNativeContextDirectory(root string) (string, error) {
	base, e := filepath.Abs(os.TempDir())
	if e != nil {
		return "", errEvidence
	}
	outside := func(p string) bool {
		if !strings.EqualFold(filepath.VolumeName(root), filepath.VolumeName(p)) {
			return true
		}
		rel, e := filepath.Rel(root, p)
		return e == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))
	}
	if !outside(base) {
		base = filepath.Dir(root)
	}
	if !outside(base) {
		return "", errEvidence
	}
	dir, e := os.MkdirTemp(base, "syt-source-context-")
	if e != nil {
		return "", errEvidence
	}
	if os.Remove(dir) != nil || controller.PrivateDirectory(dir) != nil {
		return "", errEvidence
	}
	return dir, nil
}
