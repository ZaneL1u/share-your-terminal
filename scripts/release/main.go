// Command release signs manifests and generates trusted launchers on a developer
// machine. It is never downloaded or required by a product client.
package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

type policyFile struct {
	Publisher    string                `json:"publisher"`
	Mode         release.PublisherMode `json:"mode"`
	PublicKeyPEM string                `json:"public_key_pem"`
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, fmt.Errorf("release input unavailable")
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Size() > limit {
		return nil, fmt.Errorf("release input rejected")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, fmt.Errorf("release input rejected")
	}
	return b, nil
}
func loadPolicy(path string, closed bool) (release.PublisherPolicy, error) {
	b, e := readBounded(path, 65536)
	if e != nil {
		return release.PublisherPolicy{}, e
	}
	var f policyFile
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&f) != nil {
		return release.PublisherPolicy{}, fmt.Errorf("publisher policy rejected")
	}
	if d.Decode(new(any)) != io.EOF {
		return release.PublisherPolicy{}, fmt.Errorf("publisher policy rejected")
	}
	block, rest := pem.Decode([]byte(f.PublicKeyPEM))
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
		return release.PublisherPolicy{}, fmt.Errorf("publisher key rejected")
	}
	key, e := x509.ParsePKIXPublicKey(block.Bytes)
	if e != nil {
		return release.PublisherPolicy{}, fmt.Errorf("publisher key rejected")
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return release.PublisherPolicy{}, fmt.Errorf("publisher key rejected")
	}
	p := release.PublisherPolicy{Publisher: f.Publisher, Mode: f.Mode, PublicKey: rsaKey, ScriptSHA256: hex.EncodeToString(make([]byte, 32))}
	if p.Validate() != nil || (!closed && p.RequireProduction() != nil) || (closed && p.Mode != release.TestCandidate) {
		return release.PublisherPolicy{}, fmt.Errorf("publisher mode rejected")
	}
	return p, nil
}
func run(args []string) error {
	if len(args) > 0 && args[0] == "candidate" {
		return runCandidate(args[1:])
	}
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	policy := fs.String("policy", "", "explicit publisher policy JSON (required)")
	closed := fs.Bool("closed-test-candidate", false, "explicit synthetic private candidate only")
	template := fs.String("template", "", "reviewed bootstrap template")
	output := fs.String("output", "", "new output script path")
	source := fs.String("source", "", "HTTPS bootstrap URL")
	ver := fs.String("version", "", "exact immutable version")
	targetOS := fs.String("os", "", "target OS")
	arch := fs.String("arch", "", "target architecture")
	asset := fs.String("asset", "", "expected safe asset basename")
	manifest := fs.String("manifest", "", "manifest to sign")
	keyPath := fs.String("private-key", "", "protected local RSA PKCS8 PEM")
	sigPath := fs.String("signature", "", "new detached signature path")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *policy == "" {
		return fmt.Errorf("explicit publisher policy required")
	}
	p, e := loadPolicy(*policy, *closed)
	if e != nil {
		return e
	}
	if *manifest != "" {
		if *keyPath == "" || *sigPath == "" || *template != "" {
			return fmt.Errorf("invalid signing arguments")
		}
		// ReadPrivate pins file/parent identity and checks ownership and the
		// native protection boundary (Unix permissions or Windows DACL).
		kb, e := controller.ReadPrivate(*keyPath, 16384)
		if e != nil {
			return fmt.Errorf("private key must be an owned protected regular file in a protected directory")
		}

		block, rest := pem.Decode(kb)
		if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
			return fmt.Errorf("private key rejected")
		}
		parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
		if e != nil {
			return fmt.Errorf("private key rejected")
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("private key rejected")
		}
		raw, e := readBounded(*manifest, 65536)
		if e != nil {
			return e
		}
		sig, e := release.SignManifest(raw, key, p)
		if e != nil {
			return e
		}
		return writeNew(*sigPath, sig)
	}
	if *template == "" || *output == "" || *source == "" {
		return fmt.Errorf("invalid generation arguments")
	}
	raw, e := readBounded(*template, 65536)
	if e != nil {
		return e
	}
	script, e := release.RenderBootstrap(raw, p, release.Expectation{Version: *ver, OS: *targetOS, Arch: *arch, Asset: *asset})
	if e != nil {
		return e
	}
	sum := sha256.Sum256(script)
	p.ScriptSHA256 = hex.EncodeToString(sum[:])
	line, e := release.TrustedLauncher(script, *source, p, *targetOS)
	if e != nil {
		return e
	}
	if e = writeNew(*output, script); e != nil {
		return e
	}
	if *closed {
		fmt.Fprintln(os.Stdout, "CLOSED SYNTHETIC TEST CANDIDATE; NOT A PRODUCTION RELEASE")
	}
	fmt.Fprintln(os.Stdout, line)
	return nil
}
func writeNew(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return fmt.Errorf("release output unavailable")
	}
	_, e = f.Write(b)
	ce := f.Close()
	if e != nil || ce != nil {
		return fmt.Errorf("release output failed")
	}
	return nil
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
