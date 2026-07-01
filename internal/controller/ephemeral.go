package controller

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
)

// Ephemeral owns a protected original directory, file ID and pinned reader.
// It is target-local launch material, never a cache or a connection grant.
type Ephemeral struct {
	path      string
	file      os.FileInfo
	directory os.FileInfo
	root      *os.Root
	pin       *os.File
}

// NewEphemeral establishes protection before bytes and retains identities until
// every process/pump joins. No replacement can acquire this cleanup capability.
func NewEphemeral(data []byte) (*Ephemeral, error) {
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, ErrPrivate
	}
	dir := filepath.Join(os.TempDir(), "syt-exec-"+hex.EncodeToString(nonce[:]))
	if PrivateDirectory(dir) != nil {
		return nil, ErrPrivate
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, ErrPrivate
	}
	identity, e := root.Stat(".")
	if e != nil {
		root.Close()
		return nil, ErrPrivate
	}
	path := filepath.Join(dir, "command")
	info, e := writePrivate(path, data)
	if e != nil {
		root.Close()
		_ = removePrivateDirectory(dir, identity)
		return nil, e
	}
	pin, e := pinEphemeral(root, path)
	if e != nil {
		root.Close()
		return nil, ErrPrivate
	}
	current, e := pin.Stat()
	if e != nil || !os.SameFile(info, current) || checkOpenFile(pin, current) != nil {
		pin.Close()
		root.Close()
		return nil, ErrPrivate
	}
	return &Ephemeral{path, info, identity, root, pin}, nil
}
func (e *Ephemeral) Path() string { return e.path }

// Remove refuses changed ownership, permissions, reparse points and file IDs.
func (e *Ephemeral) Remove() error {
	defer e.root.Close()
	defer e.pin.Close()
	info, err := privateReadStat(e.root, "command")
	if err != nil || !os.SameFile(e.file, info) || !sameDirectory(e.path, e.directory) || checkOpenFile(e.pin, e.file) != nil {
		return ErrPrivate
	}
	if e.pin.Close() != nil {
		return ErrPrivate
	}
	if e.root.Remove("command") != nil {
		return ErrPrivate
	}
	if e.root.Close() != nil {
		return ErrPrivate
	}
	return removePrivateDirectory(filepath.Dir(e.path), e.directory)
}
