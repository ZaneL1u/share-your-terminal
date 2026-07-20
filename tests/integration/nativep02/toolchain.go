package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Tool digests contain no paths. Check both pathname boundaries and file identity
// around streaming reads; never retain executable bytes or mutate host assets.
func nativeToolDigest(paths []string) (string, error) {
	if len(paths) != 3 {
		return "", errEvidence
	}
	hashes := []string{}
	seen := map[string]bool{}
	for _, path := range paths {
		if !filepath.IsAbs(path) || seen[path] {
			return "", errEvidence
		}
		seen[path] = true
		if !toolPathBoundary(path) {
			return "", errEvidence
		}
		before, e := os.Stat(path)
		if e != nil || !before.Mode().IsRegular() || before.Size() == 0 || before.Size() > 256<<20 {
			return "", errEvidence
		}
		f, e := os.Open(path)
		if e != nil {
			return "", errEvidence
		}
		opened, e := f.Stat()
		if e != nil || !os.SameFile(before, opened) {
			f.Close()
			return "", errEvidence
		}
		h := sha256.New()
		n, readErr := io.Copy(h, io.LimitReader(f, (256<<20)+1))
		after, statErr := f.Stat()
		closeErr := f.Close()
		current, currentErr := os.Stat(path)
		if !toolPathBoundary(path) || readErr != nil || statErr != nil || closeErr != nil || currentErr != nil || n != before.Size() || !os.SameFile(before, after) || !os.SameFile(before, current) || after.Size() != before.Size() || current.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || !current.ModTime().Equal(before.ModTime()) {
			return "", errEvidence
		}
		hashes = append(hashes, hex.EncodeToString(h.Sum(nil)))
	}
	return digest([]byte(strings.Join(hashes, ":"))), nil
}
func verifyNativeToolSelection(expected string) error {
	goPath, e := exec.LookPath("go")
	if e != nil {
		return errEvidence
	}
	paths := []string{goPath, os.Getenv("CC"), os.Getenv("CXX")}
	for _, path := range paths {
		if !windowsExecutable(path) {
			return errEvidence
		}
	}
	actual, e := nativeToolDigest(paths)
	if e != nil || actual != expected {
		return errEvidence
	}
	return nil
}
func manifestScriptDigest(m manifest) string {
	for _, f := range m.Files {
		if f.Path == "tests/integration/nativep02/remote.ps1" {
			return f.SHA256
		}
	}
	return ""
}

func toolPathBoundary(path string) bool {
	for current := path; ; current = filepath.Dir(current) {
		info, e := os.Lstat(current)
		if e != nil || info.Mode()&os.ModeSymlink != 0 || !noReparse(current) {
			return false
		}
		if filepath.Dir(current) == current {
			return true
		}
	}
}
