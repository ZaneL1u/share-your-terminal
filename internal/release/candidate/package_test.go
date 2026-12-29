package candidate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// These bounded synthetic archives are development evidence, not native or
// delivery acceptance. Readers deliberately do not call the encoder as oracle.
const archiveTestLimit = 2 << 20

type decodedMember struct {
	header tar.Header
	data   []byte
}

// readCompleteTar supplements the standard reader's permissive EOF handling:
// an absent end marker can otherwise look like a valid end of archive.
func readCompleteTar(raw []byte) (map[string]decodedMember, error) {
	if len(raw) > archiveTestLimit || len(raw)%512 != 0 {
		return nil, errors.New("tar size or alignment")
	}
	r := tar.NewReader(bytes.NewReader(raw))
	members := map[string]decodedMember{}
	offset := 0
	for {
		h, err := r.Next()
		if err == io.EOF {
			if len(raw)-offset != 1024 || !allZero(raw[offset:]) {
				return nil, errors.New("tar requires two complete zero terminator blocks")
			}
			return members, nil
		}
		if err != nil {
			return nil, err
		}
		if len(members) >= 2048 || h.Size < 0 || h.Size > archiveTestLimit || (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir && !(h.Typeflag == tar.TypeSymlink && h.Name == "usr/local/bin/syt-server" && h.Linkname == "share-your-terminal-server")) {
			return nil, errors.New("tar member bound or type")
		}
		if _, exists := members[h.Name]; exists {
			return nil, errors.New("duplicate tar member")
		}
		data, err := io.ReadAll(io.LimitReader(r, archiveTestLimit+1))
		if err != nil || int64(len(data)) != h.Size {
			return nil, fmt.Errorf("tar member incomplete: %w", err)
		}
		// All fixture names fit one USTAR header; no extended headers are expected.
		end := offset + 512 + len(data)
		padded := end
		if rem := padded % 512; rem != 0 {
			padded += 512 - rem
		}
		if end > len(raw) || padded > len(raw) || !allZero(raw[end:padded]) {
			return nil, errors.New("tar member padding")
		}
		offset = padded
		members[h.Name] = decodedMember{*h, data}
	}
}
func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
func archiveSHA256(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

func readCompleteGZIP(raw []byte, max int64) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(r, max+1))
	closeErr := r.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > max {
		return nil, errors.New("gzip output bound")
	}
	// ReadAll must reach the decoder's EOF, which validates CRC and ISIZE.
	if len(raw) < 18 || binary.LittleEndian.Uint32(raw[len(raw)-8:]) != crc32.ChecksumIEEE(data) || binary.LittleEndian.Uint32(raw[len(raw)-4:]) != uint32(len(data)) {
		return nil, errors.New("gzip footer")
	}
	return data, nil
}
func requireMembers(t *testing.T, raw []byte, want map[string]decodedMember) {
	t.Helper()
	got, err := readCompleteTar(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("members: got %d want %d", len(got), len(want))
	}
	for name, expected := range want {
		member, ok := got[name]
		if !ok || !bytes.Equal(member.data, expected.data) {
			t.Fatalf("member %q differs from original payload", name)
		}
		h := member.header
		if h.Linkname != expected.header.Linkname || h.Mode != expected.header.Mode || h.Typeflag != expected.header.Typeflag || h.Uid != expected.header.Uid || h.Gid != expected.header.Gid || !h.ModTime.Equal(time.Unix(0, 0)) {
			t.Fatalf("member %q metadata: %+v", name, h)
		}
	}
}
func regularMember(data []byte, mode int64) decodedMember {
	return decodedMember{tar.Header{Mode: mode, Typeflag: tar.TypeReg}, data}
}
func testPayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*37 + i/251) % 256)
	}
	return b
}

func TestTarBytesCompleteFraming(t *testing.T) {
	cases := []struct {
		name  string
		files map[string][]byte
	}{
		{"empty-archive", map[string][]byte{}},
		{"empty-member", map[string][]byte{"empty": {}}},
		{"small", map[string][]byte{"small": []byte("original\x00bytes\n")}},
		{"nonaligned", map[string][]byte{"uneven": testPayload(513)}},
		{"larger", map[string][]byte{"large": testPayload(128*1024 + 29)}},
		{"multiple", map[string][]byte{"z-last": testPayload(511), "a-first": testPayload(512), "middle": testPayload(1025)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			executable := map[string]bool{"small": true, "a-first": true}
			raw, err := tarBytes(tc.files, executable)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]decodedMember{}
			for name, data := range tc.files {
				mode := int64(0644)
				if executable[name] {
					mode = 0755
				}
				want[name] = regularMember(data, mode)
			}
			requireMembers(t, raw, want)
			// Independently observe deterministic sorted headers, rather than comparing
			// another output from the same encoder.
			var names []string
			r := tar.NewReader(bytes.NewReader(raw))
			for {
				h, e := r.Next()
				if e == io.EOF {
					break
				}
				if e != nil {
					t.Fatal(e)
				}
				names = append(names, h.Name)
			}
			if !sort.StringsAreSorted(names) {
				t.Fatal("tar names are not sorted")
			}
		})
	}
	// archive/tar rejects a malformed header; our complete-reader also rejects
	// absent/partial end markers and nonzero member padding that tar tolerates.
	raw, err := tarBytes(map[string][]byte{"file": []byte("abc")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readCompleteTar(raw); err != nil {
		t.Fatalf("negative-case base archive is incomplete: %v", err)
	}
	for name, mutate := range map[string]func([]byte) []byte{
		"partial-header":      func(b []byte) []byte { return b[:100] },
		"truncated-payload":   func(b []byte) []byte { return b[:514] },
		"missing-terminators": func(b []byte) []byte { return b[:1024] },
		"one-terminator":      func(b []byte) []byte { return b[:len(b)-512] },
		"partial-terminator":  func(b []byte) []byte { return b[:len(b)-1] },
		"header-checksum":     func(b []byte) []byte { b[0] ^= 1; return b },
		"padding":             func(b []byte) []byte { b[515] = 1; return b },
		"terminator":          func(b []byte) []byte { b[len(b)-1] = 1; return b },
	} {
		t.Run("reject-"+name, func(t *testing.T) {
			if _, err := readCompleteTar(mutate(bytes.Clone(raw))); err == nil {
				t.Fatal("malformed tar accepted")
			}
		})
	}
	if _, err = tarBytes(map[string][]byte{"bad\x00name": []byte("x")}, nil); err == nil {
		t.Fatal("invalid header error discarded")
	}
}

func TestGZIPBytesCompleteStream(t *testing.T) {
	for _, n := range []int{0, 1, 13, 513, 128*1024 + 29} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			original := testPayload(n)
			raw, err := gzipBytes(original)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := readCompleteGZIP(raw, archiveTestLimit)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decoded, original) {
				t.Fatal("gzip differs from original payload")
			}
			reader, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if !reader.ModTime.IsZero() || reader.Name != "" || reader.Comment != "" {
				t.Fatal("nondeterministic gzip metadata")
			}
			if err = reader.Close(); err != nil {
				t.Fatal(err)
			}
			for label, cut := range map[string]int{"header": 5, "deflate": len(raw) / 2, "footer": len(raw) - 1, "whole-footer": len(raw) - 8} {
				t.Run("truncated-"+label, func(t *testing.T) {
					if _, e := readCompleteGZIP(raw[:cut], archiveTestLimit); e == nil {
						t.Fatal("truncated gzip accepted")
					}
				})
			}
			for label, offset := range map[string]int{"crc": len(raw) - 8, "isize": len(raw) - 4} {
				t.Run("corrupt-"+label, func(t *testing.T) {
					b := bytes.Clone(raw)
					b[offset] ^= 1
					if _, e := readCompleteGZIP(b, archiveTestLimit); !errors.Is(e, gzip.ErrChecksum) {
						t.Fatalf("expected checksum failure, got %v", e)
					}
				})
			}
			if n > 0 {
				if _, e := readCompleteGZIP(raw, int64(n-1)); e == nil {
					t.Fatal("decompression bound ignored")
				}
			}
		})
	}
}

type archiveDescriptor struct {
	MediaType string                            `json:"mediaType"`
	Digest    string                            `json:"digest"`
	Size      int64                             `json:"size"`
	Platform  struct{ Architecture, OS string } `json:"platform"`
}

func resolveArchiveBlob(t *testing.T, members map[string]decodedMember, d archiveDescriptor, media string) []byte {
	t.Helper()
	if d.MediaType != media || !strings.HasPrefix(d.Digest, "sha256:") {
		t.Fatalf("descriptor type/digest: %+v", d)
	}
	b, ok := members["blobs/sha256/"+strings.TrimPrefix(d.Digest, "sha256:")]
	if !ok || d.Size != int64(len(b.data)) || d.Digest != "sha256:"+archiveSHA256(b.data) {
		t.Fatal("descriptor does not identify exact blob bytes")
	}
	return b.data
}
func decodeArchiveJSON(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func TestOCIImageIndependentArchiveContents(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			server := append([]byte("synthetic development server; not executable\n"), testPayload(65537)...)
			roots := []byte("synthetic public CA bytes\n")
			raw, digest, err := OCIImage(server, roots, arch, "0.1.0-development", strings.Repeat("a", 40))
			if err != nil {
				t.Fatal(err)
			}
			members, err := readCompleteTar(raw)
			if err != nil {
				t.Fatal(err)
			}
			if len(members) != 5 {
				t.Fatal("OCI layout requires exactly index, layout and three blobs")
			}
			var layout struct {
				Version string `json:"imageLayoutVersion"`
			}
			decodeArchiveJSON(t, members["oci-layout"].data, &layout)
			if layout.Version != "1.0.0" {
				t.Fatal("layout version")
			}
			var index struct {
				SchemaVersion int                 `json:"schemaVersion"`
				Manifests     []archiveDescriptor `json:"manifests"`
			}
			decodeArchiveJSON(t, members["index.json"].data, &index)
			if index.SchemaVersion != 2 || len(index.Manifests) != 1 || index.Manifests[0].Platform.Architecture != arch || index.Manifests[0].Platform.OS != "linux" {
				t.Fatal("index platform/schema")
			}
			manifestRaw := resolveArchiveBlob(t, members, index.Manifests[0], "application/vnd.oci.image.manifest.v1+json")
			if digest != index.Manifests[0].Digest || digest != "sha256:"+archiveSHA256(manifestRaw) {
				t.Fatal("returned manifest digest")
			}
			var manifest struct {
				SchemaVersion int                 `json:"schemaVersion"`
				MediaType     string              `json:"mediaType"`
				Config        archiveDescriptor   `json:"config"`
				Layers        []archiveDescriptor `json:"layers"`
			}
			decodeArchiveJSON(t, manifestRaw, &manifest)
			if manifest.SchemaVersion != 2 || manifest.MediaType != "application/vnd.oci.image.manifest.v1+json" || len(manifest.Layers) != 1 {
				t.Fatal("manifest schema/type/layers")
			}
			configRaw := resolveArchiveBlob(t, members, manifest.Config, "application/vnd.oci.image.config.v1+json")
			compressed := resolveArchiveBlob(t, members, manifest.Layers[0], "application/vnd.oci.image.layer.v1.tar+gzip")
			layer, err := readCompleteGZIP(compressed, archiveTestLimit)
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				Architecture, OS string
				Config           struct {
					User, WorkingDir     string
					Entrypoint, Cmd, Env []string
					Labels               map[string]string
				}
				RootFS struct {
					Type    string
					DiffIDs []string `json:"diff_ids"`
				} `json:"rootfs"`
			}
			decodeArchiveJSON(t, configRaw, &config)
			if err := validateArchiveHealthcheck(configRaw); err != nil {
				t.Fatal(err)
			}
			if config.Architecture != arch || config.OS != "linux" || config.RootFS.Type != "layers" || !reflect.DeepEqual(config.RootFS.DiffIDs, []string{"sha256:" + archiveSHA256(layer)}) {
				t.Fatal("architecture or complete layer diffID")
			}
			if config.Config.User != "65532:65532" || config.Config.WorkingDir != "/var/lib/syt" || !reflect.DeepEqual(config.Config.Entrypoint, []string{"/usr/local/bin/share-your-terminal-server"}) || !reflect.DeepEqual(config.Config.Cmd, []string{"serve", "--config", "/var/lib/syt/config.toml", "--issuer", "/tmp/syt/issuer.sock", "--bootstrap", "/tmp/syt/admin.sock"}) || !reflect.DeepEqual(config.Config.Env, []string{"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"}) || !reflect.DeepEqual(config.Config.Labels, map[string]string{"org.opencontainers.image.version": "0.1.0-development", "org.opencontainers.image.revision": strings.Repeat("a", 40)}) {
				t.Fatal("nonroot runtime configuration")
			}
			want := map[string]decodedMember{
				"usr/local/bin/share-your-terminal-server": regularMember(server, 0755),
				"usr/local/bin/syt-server":                 {header: tar.Header{Typeflag: tar.TypeSymlink, Mode: 0777, Linkname: "share-your-terminal-server"}},
				"etc/ssl/certs/ca-certificates.crt":        regularMember(roots, 0644),
				"etc/passwd":                               regularMember([]byte("nonroot:x:65532:65532:nonroot:/var/lib/syt:/sbin/nologin\n"), 0644),
				"etc/group":                                regularMember([]byte("nonroot:x:65532:\n"), 0644),
			}
			for _, name := range []string{"var/lib/syt/", "tmp/syt/"} {
				want[name] = decodedMember{header: tar.Header{Typeflag: tar.TypeDir, Mode: 0700, Uid: 65532, Gid: 65532}}
			}
			requireMembers(t, layer, want)
			for name, member := range members {
				if member.header.Mode != 0644 || member.header.Uid != 0 || member.header.Gid != 0 || member.header.Typeflag != tar.TypeReg || !member.header.ModTime.Equal(time.Unix(0, 0)) {
					t.Fatalf("outer member metadata %s", name)
				}
			}
		})
	}
}

func TestDocumentationArchiveIndependentContentsAndBounds(t *testing.T) {
	root := t.TempDir()
	files := map[string][]byte{"index.html": []byte("<h1>Synthetic development documentation</h1>\n"), "assets/empty.css": {}, "assets/site.js": testPayload(513), "guide/large.html": testPayload(128*1024 + 17)}
	want := map[string]decodedMember{}
	for name, data := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		want[name] = regularMember(data, 0644)
	}
	raw, err := directoryArchive(root)
	if err != nil {
		t.Fatal(err)
	}
	tarRaw, err := readCompleteGZIP(raw, archiveTestLimit)
	if err != nil {
		t.Fatal(err)
	}
	requireMembers(t, tarRaw, want)
	if _, err = directoryArchive("relative-docs"); err == nil {
		t.Fatal("relative documentation path accepted")
	}
	if _, err = directoryArchive(t.TempDir()); err == nil {
		t.Fatal("empty documentation tree accepted")
	}
	t.Run("file-size-bound", func(t *testing.T) {
		dir := t.TempDir()
		f, err := os.Create(filepath.Join(dir, "oversize.html"))
		if err != nil {
			t.Fatal(err)
		}
		if err = f.Truncate((16 << 20) + 1); err != nil {
			f.Close()
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err = directoryArchive(dir); err == nil {
			t.Fatal("oversize sparse document accepted")
		}
	})
	t.Run("member-count-bound", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < 2049; i++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%04d.html", i)), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := directoryArchive(dir); err == nil {
			t.Fatal("2049 documentation members accepted")
		}
	})
}

func TestClientZIPIndependentSixTargetCompatibility(t *testing.T) {
	for _, target := range []string{"darwin-amd64", "darwin-arm64", "windows-amd64", "windows-arm64", "linux-amd64", "linux-arm64"} {
		t.Run(target, func(t *testing.T) {
			name := "share-your-terminal"
			if strings.HasPrefix(target, "windows-") {
				name = "share-your-terminal.exe"
			}
			original := append([]byte("synthetic development client "+target+"\n"), testPayload(65537)...)
			path := filepath.Join(t.TempDir(), target+".zip")
			if err := ArchiveZIP(path, name, original); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			r, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
			if err != nil {
				t.Fatal(err)
			}
			if len(r.File) != 1 {
				t.Fatal("ZIP must contain exactly the client")
			}
			f := r.File[0]
			if f.Name != name || f.Method != zip.Deflate || f.Mode().Perm() != 0755 || f.UncompressedSize64 != uint64(len(original)) || f.CRC32 != crc32.ChecksumIEEE(original) || !f.Modified.Equal(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Fatal("ZIP client metadata")
			}
			rd, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, readErr := io.ReadAll(io.LimitReader(rd, archiveTestLimit+1))
			closeErr := rd.Close()
			if readErr != nil || closeErr != nil {
				t.Fatalf("ZIP complete stream: %v / %v", readErr, closeErr)
			}
			if !bytes.Equal(data, original) {
				t.Fatal("ZIP original client differs")
			}
			if err := ArchiveZIP(path, name, original); err == nil {
				t.Fatal("existing ZIP overwritten")
			}
			if _, err = zip.NewReader(bytes.NewReader(raw[:len(raw)-1]), int64(len(raw)-1)); err == nil {
				t.Fatal("truncated ZIP directory accepted")
			}
			offset, err := f.DataOffset()
			if err != nil {
				t.Fatal(err)
			}
			corrupt := bytes.Clone(raw)
			corrupt[offset+int64(f.CompressedSize64)/2] ^= 0xff
			broken, err := zip.NewReader(bytes.NewReader(corrupt), int64(len(corrupt)))
			if err != nil {
				t.Fatal(err)
			}
			br, err := broken.File[0].Open()
			if err != nil {
				t.Fatal(err)
			}
			_, readErr = io.Copy(io.Discard, br)
			closeErr = br.Close()
			if readErr == nil && closeErr == nil {
				t.Fatal("corrupted ZIP payload accepted without CRC/stream error")
			}
		})
	}
}

// Docker's Healthcheck extension is independent of OCI's standard runtime fields.
// Decode actual config bytes with encoding/json; expected values do not come from
// the packager, so an omitted extension cannot pass through self-comparison.
type archiveHealthcheck struct {
	Test                           []string
	Interval, Timeout, StartPeriod int64
	Retries                        int
}

func expectedArchiveHealthcheck() archiveHealthcheck {
	return archiveHealthcheck{
		Test:     []string{"CMD", "/usr/local/bin/share-your-terminal-server", "health", "--config", "/var/lib/syt/config.toml", "--tls-ca-file", "/var/lib/syt/ca.pem"},
		Interval: 2000000000, Timeout: 5000000000, StartPeriod: 5000000000, Retries: 2,
	}
}
func validateArchiveHealthcheck(raw []byte) error {
	var config struct {
		Config struct{ Healthcheck *archiveHealthcheck }
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return err
	}
	if config.Config.Healthcheck == nil || !reflect.DeepEqual(*config.Config.Healthcheck, expectedArchiveHealthcheck()) {
		return errors.New("OCI config requires exact Docker Healthcheck command and nanosecond options")
	}
	return nil
}

// The Dockerfile uses JSON exec form; neither this contract nor the generated
// image permits CMD-SHELL, NONE, duplicate options or a different trust path.
func validateDockerfileHealthcheck(raw []byte) error {
	var declaration string
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.EqualFold(fields[0], "HEALTHCHECK") {
			count++
			declaration = line
		}
	}
	if count != 1 {
		return errors.New("Dockerfile requires one healthcheck")
	}
	options, command, ok := strings.Cut(strings.TrimPrefix(declaration, "HEALTHCHECK"), " CMD ")
	if !ok {
		return errors.New("Dockerfile requires JSON CMD healthcheck")
	}
	fields := strings.Fields(options)
	want := []string{"--interval=2s", "--timeout=5s", "--start-period=5s", "--retries=2"}
	sort.Strings(fields)
	sort.Strings(want)
	if !reflect.DeepEqual(fields, want) {
		return errors.New("Dockerfile healthcheck options drift")
	}
	var argv []string
	if err := json.Unmarshal([]byte(command), &argv); err != nil {
		return err
	}
	if !reflect.DeepEqual(argv, expectedArchiveHealthcheck().Test[1:]) {
		return errors.New("Dockerfile healthcheck argv drift")
	}
	return nil
}

func TestOCIHealthcheckRejectsMetadataDrift(t *testing.T) {
	base := expectedArchiveHealthcheck()
	encode := func(h any) []byte {
		b, err := json.Marshal(map[string]any{"config": map[string]any{"Healthcheck": h}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err := validateArchiveHealthcheck(encode(base)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"missing": []byte(`{"config":{}}`), "null": []byte(`{"config":{"Healthcheck":null}}`),
		"empty": []byte(`{"config":{"Healthcheck":{}}}`),
	} {
		t.Run(name, func(t *testing.T) {
			if validateArchiveHealthcheck(raw) == nil {
				t.Fatal("invalid health metadata accepted")
			}
		})
	}
	for _, field := range []string{"Test", "Interval", "Timeout", "StartPeriod", "Retries"} {
		t.Run("missing-"+field, func(t *testing.T) {
			var config map[string]map[string]map[string]any
			if err := json.Unmarshal(encode(base), &config); err != nil {
				t.Fatal(err)
			}
			delete(config["config"]["Healthcheck"], field)
			raw, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			if validateArchiveHealthcheck(raw) == nil {
				t.Fatal("missing healthcheck field accepted")
			}
		})
	}
	mutations := map[string]func(*archiveHealthcheck){
		"disabled":       func(h *archiveHealthcheck) { h.Test = []string{"NONE"} },
		"shell":          func(h *archiveHealthcheck) { h.Test[0] = "CMD-SHELL" },
		"binary":         func(h *archiveHealthcheck) { h.Test[1] = "/bin/curl" },
		"subcommand":     func(h *archiveHealthcheck) { h.Test[2] = "serve" },
		"config-flag":    func(h *archiveHealthcheck) { h.Test[3] = "--configuration" },
		"config-path":    func(h *archiveHealthcheck) { h.Test[4] = "/tmp/config.toml" },
		"ca-flag":        func(h *archiveHealthcheck) { h.Test[5] = "--insecure" },
		"ca-path":        func(h *archiveHealthcheck) { h.Test[6] = "/etc/ssl/cert.pem" },
		"missing-config": func(h *archiveHealthcheck) { h.Test = append(h.Test[:3], h.Test[5:]...) },
		"missing-ca":     func(h *archiveHealthcheck) { h.Test = h.Test[:5] },
		"extra-argv":     func(h *archiveHealthcheck) { h.Test = append(h.Test, "--insecure") },
		"interval":       func(h *archiveHealthcheck) { h.Interval++ },
		"timeout":        func(h *archiveHealthcheck) { h.Timeout++ },
		"start-period":   func(h *archiveHealthcheck) { h.StartPeriod++ },
		"retries":        func(h *archiveHealthcheck) { h.Retries++ },
		"zero-interval":  func(h *archiveHealthcheck) { h.Interval = 0 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			h := expectedArchiveHealthcheck()
			mutate(&h)
			if validateArchiveHealthcheck(encode(h)) == nil {
				t.Fatal("invalid health metadata accepted")
			}
		})
	}
}

func TestOCIHealthcheckDockerfileContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	if err = validateDockerfileHealthcheck(raw); err != nil {
		t.Fatal(err)
	}
	// Each mutation independently changes the real deployment declaration, keeping
	// failures attributable to the changed command, option or required argv.
	mutations := map[string][2]string{
		"disabled":         {"HEALTHCHECK --interval", "HEALTHCHECK NONE --interval"},
		"shell":            {`CMD ["/usr/local/bin/share-your-terminal-server", "health"`, `CMD-SHELL ["/usr/local/bin/share-your-terminal-server", "health"`},
		"binary":           {`["/usr/local/bin/share-your-terminal-server", "health"`, `["/bin/curl", "health"`},
		"subcommand":       {`"health"`, `"serve"`},
		"config-flag":      {`"--config", "/var/lib/syt/config.toml", "--tls-ca-file"`, `"--configuration", "/var/lib/syt/config.toml", "--tls-ca-file"`},
		"config-path":      {`"/var/lib/syt/config.toml", "--tls-ca-file"`, `"/tmp/config.toml", "--tls-ca-file"`},
		"missing-config":   {`"--config", "/var/lib/syt/config.toml", "--tls-ca-file"`, `"--tls-ca-file"`},
		"ca-flag":          {`"--tls-ca-file"`, `"--insecure"`},
		"ca-path":          {`"/var/lib/syt/ca.pem"`, `"/tmp/ca.pem"`},
		"missing-ca":       {`, "--tls-ca-file", "/var/lib/syt/ca.pem"`, ``},
		"interval":         {"--interval=2s", "--interval=3s"},
		"timeout":          {"--timeout=5s", "--timeout=6s"},
		"start-period":     {"--start-period=5s", "--start-period=6s"},
		"retries":          {"--retries=2", "--retries=3"},
		"missing-option":   {"--timeout=5s ", ""},
		"duplicate-option": {"--interval=2s", "--interval=2s --interval=2s"},
	}
	for name, pair := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
			if bytes.Equal(changed, raw) {
				t.Fatal("mutation did not change Dockerfile")
			}
			if validateDockerfileHealthcheck(changed) == nil {
				t.Fatal("Dockerfile health drift accepted")
			}
		})
	}
	for _, raw := range [][]byte{nil, []byte("HEALTHCHECK NONE"), append(bytes.Clone(raw), []byte("\nHEALTHCHECK NONE\n")...)} {
		if validateDockerfileHealthcheck(raw) == nil {
			t.Fatal("missing/disabled/duplicate Dockerfile health accepted")
		}
	}
}
