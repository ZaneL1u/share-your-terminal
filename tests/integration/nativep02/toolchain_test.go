package main

import (
	"bytes"
	"context"
	"github.com/ZaneL1u/share-your-terminal/tools/toolchain"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeToolDigestBoundaries(t *testing.T) {
	root, rootErr := filepath.EvalSymlinks(t.TempDir())
	if rootErr != nil {
		t.Fatal("fixture root")
	}
	paths := []string{}
	hashes := []string{}
	for _, name := range []string{"go.exe", "clang.exe", "clang++.exe"} {
		path := filepath.Join(root, name)
		content := []byte("synthetic-" + name)
		if os.WriteFile(path, content, 0600) != nil {
			t.Fatal("fixture")
		}
		paths = append(paths, path)
		hashes = append(hashes, digest(content))
	}
	got, e := nativeToolDigest(paths)
	if e != nil || got != digest([]byte(strings.Join(hashes, ":"))) {
		t.Fatal("actual tool bytes not bound", e)
	}
	for _, bad := range [][]string{nil, paths[:2], {paths[0], paths[0], paths[2]}, {paths[0], root, paths[2]}, {paths[0], filepath.Join(root, "missing.exe"), paths[2]}, {"go.exe", paths[1], paths[2]}} {
		if _, e := nativeToolDigest(bad); e == nil {
			t.Fatal("unsafe tool path accepted")
		}
	}
	link := filepath.Join(root, "link.exe")
	if e := os.Symlink(paths[0], link); e != nil {
		t.Fatal("real link fixture unavailable")
	} else {
		if _, e := nativeToolDigest([]string{link, paths[1], paths[2]}); e == nil {
			t.Fatal("tool symlink followed")
		}
	}
	if os.WriteFile(paths[0], []byte("different synthetic tool"), 0600) != nil {
		t.Fatal("fixture")
	}
	changed, e := nativeToolDigest(paths)
	if e != nil || changed == got {
		t.Fatal("changed tool bytes not distinguished")
	}
}

func TestNativeToolReplacementLinkBoundary(t *testing.T) {
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal("fixture root")
	}
	original := filepath.Join(root, "go.exe")
	saved := filepath.Join(root, "saved.exe")
	if os.WriteFile(original, []byte("synthetic tool"), 0600) != nil {
		t.Fatal("fixture")
	}
	// File.Stat captures the actual native handle identity before rename.
	// Path-based Stat defers the Windows file-ID lookup until SameFile.
	// Close the handle after Stat: os.Open does not grant FILE_SHARE_DELETE,
	// so retaining it would block the native rename rather than test the link.
	handle, e := os.Open(original)
	if e != nil {
		t.Fatal("fixture handle")
	}
	before, e := handle.Stat()
	closeErr := handle.Close()
	if closeErr != nil {
		t.Fatal("fixture identity handle close")
	}
	if e != nil || !toolPathBoundary(original) {
		t.Fatal("initial boundary")
	}
	if os.Rename(original, saved) != nil {
		t.Fatal("fixture rename")
	}
	if os.Symlink(saved, original) != nil {
		t.Fatal("replacement-link fixture unavailable")
	}
	linked, e := os.Open(original)
	if e != nil {
		t.Fatal("replacement-link handle")
	}
	defer linked.Close()
	current, e := linked.Stat()
	if e != nil || !os.SameFile(before, current) {
		t.Fatal("fixture must preserve file identity")
	}
	content, e := os.ReadFile(original)
	if e != nil || !bytes.Equal(content, []byte("synthetic tool")) {
		t.Fatal("replacement must preserve actual tool bytes")
	}
	if toolPathBoundary(original) {
		t.Fatal("same-file replacement link accepted")
	}
}

func TestNativeToolAncestorLinkBoundaries(t *testing.T) {
	// Each level has identical reachable bytes, so byte equality cannot mask a
	// final-file or ancestor reparse boundary. Native Windows uses real symlinks.
	for _, level := range []string{"outer", "inner"} {
		t.Run(level, func(t *testing.T) {
			root, e := filepath.EvalSymlinks(t.TempDir())
			if e != nil {
				t.Fatal("fixture root")
			}
			original := filepath.Join(root, "outer", "inner", "go.exe")
			if os.MkdirAll(filepath.Dir(original), 0700) != nil || os.WriteFile(original, []byte("synthetic tool"), 0600) != nil {
				t.Fatal("fixture")
			}
			handle, e := os.Open(original)
			if e != nil {
				t.Fatal("fixture handle")
			}
			before, e := handle.Stat()
			if handle.Close() != nil {
				t.Fatal("fixture identity handle close")
			}
			if e != nil || !toolPathBoundary(original) {
				t.Fatal("initial boundary")
			}
			boundary := filepath.Join(root, "outer")
			if level == "inner" {
				boundary = filepath.Join(boundary, "inner")
			}
			saved := boundary + "-saved"
			if os.Rename(boundary, saved) != nil || os.Symlink(saved, boundary) != nil {
				t.Fatal("ancestor replacement fixture unavailable")
			}
			linked, e := os.Open(original)
			if e != nil {
				t.Fatal("linked tool")
			}
			defer linked.Close()
			after, e := linked.Stat()
			if e != nil || !os.SameFile(before, after) {
				t.Fatal("ancestor fixture changed tool identity")
			}
			content, e := os.ReadFile(original)
			if e != nil || !bytes.Equal(content, []byte("synthetic tool")) {
				t.Fatal("ancestor fixture changed actual bytes")
			}
			if toolPathBoundary(original) {
				t.Fatal("ancestor link accepted after read")
			}
			for _, name := range []string{"clang.exe", "clang++.exe"} {
				if os.WriteFile(filepath.Join(root, name), []byte("synthetic compiler"), 0600) != nil {
					t.Fatal("fixture compiler")
				}
			}
			if _, e := nativeToolDigest([]string{original, filepath.Join(root, "clang.exe"), filepath.Join(root, "clang++.exe")}); e == nil {
				t.Fatal("ancestor link accepted before read")
			}
		})
	}
}

func TestNativeToolReplacementIdentityBoundary(t *testing.T) {
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal("fixture root")
	}
	original := filepath.Join(root, "go.exe")
	saved := filepath.Join(root, "saved.exe")
	if os.WriteFile(original, []byte("synthetic tool"), 0600) != nil {
		t.Fatal("fixture")
	}
	handle, e := os.Open(original)
	if e != nil {
		t.Fatal("original handle")
	}
	before, e := handle.Stat()
	if handle.Close() != nil {
		t.Fatal("fixture identity handle close")
	}
	if e != nil {
		t.Fatal("original identity")
	}
	if os.Rename(original, saved) != nil || os.WriteFile(original, []byte("synthetic tool"), 0600) != nil {
		t.Fatal("same-byte replacement")
	}
	replacement, e := os.Open(original)
	if e != nil {
		t.Fatal("replacement handle")
	}
	defer replacement.Close()
	after, e := replacement.Stat()
	if e != nil || os.SameFile(before, after) {
		t.Fatal("same-byte replacement identity accepted")
	}
	content, e := os.ReadFile(original)
	if e != nil || !bytes.Equal(content, []byte("synthetic tool")) || !toolPathBoundary(original) {
		t.Fatal("replacement must isolate identity from bytes and link boundaries")
	}
}

func TestNativeExplicitSourceDirectory(t *testing.T) {
	source, e := filepath.Abs(filepath.Join("..", "..", ".."))
	if e != nil {
		t.Fatal("source")
	}
	previous, e := os.Getwd()
	if e != nil {
		t.Fatal("caller cwd")
	}
	defer os.Chdir(previous)
	outside, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal("outside fixture")
	}
	if os.Chdir(outside) != nil {
		t.Fatal("outside caller")
	}
	restore, e := nativeSourceDirectory(source)
	if e != nil {
		t.Fatal("source bind")
	}
	if toolchain.Name() != "go1.26.11" {
		t.Fatal("ambient toolchain selected")
	}
	if restore() != nil {
		t.Fatal("caller restore")
	}
	if cwd, e := os.Getwd(); e != nil || cwd != outside {
		t.Fatal("caller cwd changed")
	}
	if run(context.Background(), options{phase: "invalid", host: "local", source: source}) == nil {
		t.Fatal("invalid phase accepted from external caller")
	}
	if cwd, e := os.Getwd(); e != nil || cwd != outside {
		t.Fatal("entry did not restore external caller")
	}
	if run(context.Background(), options{phase: "P03", host: "local", source: filepath.Join(outside, "missing")}) == nil {
		t.Fatal("missing source accepted")
	}
	if cwd, e := os.Getwd(); e != nil || cwd != outside {
		t.Fatal("failed binding changed caller cwd")
	}
}
