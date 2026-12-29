// Package controller holds target-local private file, process ownership, TLS
// trust and terminal-sanitizing primitives shared by syt, syt-server and their
// tests. The retired `share-your-terminal connect` controller client is gone: helpers use
// standard OpenSSH with platform-registered keys, so nothing here exports or
// imports a connection credential.
package controller

import (
	"bytes"
	"crypto/ed25519"
	"errors"
)

// MaxPrivateBytes bounds protected configuration, certificate and key files
// read before parsing or allocation.
const MaxPrivateBytes = 64 << 10

// ErrPrivate is a content-free error for unsafe private files and key material.
var ErrPrivate = errors.New("invalid or unsafe private material")

// PrivateKey validates the redundant public suffix before any use.
func PrivateKey(b []byte) (ed25519.PrivateKey, error) {
	if len(b) != 64 {
		return nil, ErrPrivate
	}
	k := ed25519.NewKeyFromSeed(b[:32])
	if !bytes.Equal(k, b) {
		return nil, ErrPrivate
	}
	return k, nil
}
