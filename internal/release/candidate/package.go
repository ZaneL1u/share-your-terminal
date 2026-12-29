package candidate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
)

// ArchiveZIP creates a deterministic one-file container, exclusively.
func ArchiveZIP(path, name string, b []byte) error {
	raw, e := zipBytes(name, b)
	if e != nil {
		return e
	}
	return writeNew(path, raw)
}
func zipBytes(name string, b []byte) ([]byte, error) {
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	h := &zip.FileHeader{Name: name, Method: zip.Deflate}
	h.SetMode(0755)
	h.Modified = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	f, e := w.CreateHeader(h)
	if e != nil {
		return nil, e
	}
	if _, e = f.Write(b); e != nil {
		return nil, e
	}
	e = w.Close()
	return out.Bytes(), e
}
func tarBytes(files map[string][]byte, executable map[string]bool) ([]byte, error) {
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for _, name := range keys(files) {
		mode := int64(0644)
		if executable[name] {
			mode = 0755
		}
		if e := w.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(files[name])), ModTime: time.Unix(0, 0)}); e != nil {
			return nil, e
		}
		if _, e := w.Write(files[name]); e != nil {
			return nil, e
		}
	}
	// Close appends archive framing; read the final slice only after it succeeds.
	if e := w.Close(); e != nil {
		return nil, e
	}
	return out.Bytes(), nil
}
func gzipBytes(b []byte) ([]byte, error) {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, e := w.Write(b); e != nil {
		return nil, e
	}
	// Close appends archive framing; read the final slice only after it succeeds.
	if e := w.Close(); e != nil {
		return nil, e
	}
	return out.Bytes(), nil
}

// OCIImage constructs a runnable OCI image layout with a static Go server and
// explicit CA roots. The returned digest identifies the manifest, not the tar.
// No daemon, registry, Node runtime, host shell or root user enters the image.
func OCIImage(server, roots []byte, arch, version, commit string) ([]byte, string, error) {
	var layerBuffer bytes.Buffer
	tw := tar.NewWriter(&layerBuffer)
	for _, name := range []string{"var/lib/syt/", "tmp/syt/"} {
		if e := tw.WriteHeader(&tar.Header{Name: name, Mode: 0700, Uid: 65532, Gid: 65532, Typeflag: tar.TypeDir, ModTime: time.Unix(0, 0)}); e != nil {
			return nil, "", e
		}
	}
	files := map[string][]byte{"usr/local/bin/share-your-terminal-server": server, "etc/ssl/certs/ca-certificates.crt": roots, "etc/passwd": []byte("nonroot:x:65532:65532:nonroot:/var/lib/syt:/sbin/nologin\n"), "etc/group": []byte("nonroot:x:65532:\n")}
	for _, name := range keys(files) {
		mode := int64(0644)
		if name == "usr/local/bin/share-your-terminal-server" {
			mode = 0755
		}
		if e := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(files[name])), ModTime: time.Unix(0, 0)}); e != nil {
			return nil, "", e
		}
		if _, e := tw.Write(files[name]); e != nil {
			return nil, "", e
		}
	}
	// Keep the previous command as a link, without duplicating the binary.
	if e := tw.WriteHeader(&tar.Header{Name: "usr/local/bin/syt-server", Typeflag: tar.TypeSymlink, Linkname: "share-your-terminal-server", Mode: 0777, ModTime: time.Unix(0, 0)}); e != nil {
		return nil, "", e
	}
	e := tw.Close()
	layer := layerBuffer.Bytes()
	if e != nil {
		return nil, "", e
	}
	compressed, e := gzipBytes(layer)
	if e != nil {
		return nil, "", e
	}
	// Healthcheck is Docker's image-config extension; OCI runtime fields alone
	// do not activate probing. Keep its exec argv and durations in Dockerfile sync.
	config, _ := json.Marshal(map[string]any{"architecture": arch, "os": "linux", "config": map[string]any{"User": "65532:65532", "WorkingDir": "/var/lib/syt", "Entrypoint": []string{"/usr/local/bin/share-your-terminal-server"}, "Cmd": []string{"serve", "--config", "/var/lib/syt/config.toml", "--issuer", "/tmp/syt/issuer.sock", "--bootstrap", "/tmp/syt/admin.sock"}, "Labels": map[string]string{"org.opencontainers.image.version": version, "org.opencontainers.image.revision": commit}, "Env": []string{"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"}, "Healthcheck": map[string]any{"Test": []string{"CMD", "/usr/local/bin/share-your-terminal-server", "health", "--config", "/var/lib/syt/config.toml", "--tls-ca-file", "/var/lib/syt/ca.pem"}, "Interval": int64(2 * time.Second), "Timeout": int64(5 * time.Second), "StartPeriod": int64(5 * time.Second), "Retries": 2}}, "rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + Digest(layer)}}})
	descriptor := func(media string, b []byte) map[string]any {
		return map[string]any{"mediaType": media, "digest": "sha256:" + Digest(b), "size": len(b)}
	}
	manifest, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": descriptor("application/vnd.oci.image.config.v1+json", config), "layers": []any{descriptor("application/vnd.oci.image.layer.v1.tar+gzip", compressed)}})
	desc := descriptor("application/vnd.oci.image.manifest.v1+json", manifest)
	desc["platform"] = map[string]string{"architecture": arch, "os": "linux"}
	index, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []any{desc}})
	files = map[string][]byte{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`), "index.json": index, "blobs/sha256/" + Digest(config): config, "blobs/sha256/" + Digest(compressed): compressed, "blobs/sha256/" + Digest(manifest): manifest}
	archive, e := tarBytes(files, nil)
	return archive, "sha256:" + Digest(manifest), e
}

// WindowsResource generates a Go-linker compatible COFF .rsrc object containing
// real VS_VERSION_INFO. It is supplied through -overlay without dirtying source.
// It does not write an Authenticode signature or claim native Windows execution.
func WindowsResource(arch, version string) ([]byte, error) {
	if arch != "amd64" && arch != "arm64" {
		return nil, rejected
	}
	var major, minor, patch uint32
	if _, e := fmt.Sscanf(strings.Split(version, "-")[0], "%d.%d.%d", &major, &minor, &patch); e != nil || major > 65535 || minor > 65535 || patch > 65535 {
		return nil, rejected
	}
	words := []uint32{0xfeef04bd, 0x00010000, major<<16 | minor, patch << 16, major<<16 | minor, patch << 16, 0x3f, 0, 0x40004, 1, 0, 0, 0}
	var fixed bytes.Buffer
	for _, v := range words {
		binary.Write(&fixed, binary.LittleEndian, v)
	}
	utf := func(s string) []byte {
		var b bytes.Buffer
		for _, v := range utf16.Encode([]rune(s + "\x00")) {
			binary.Write(&b, binary.LittleEndian, v)
		}
		return b.Bytes()
	}
	block := func(key string, value, children []byte, valueLen uint16, typ uint16) []byte {
		var b bytes.Buffer
		binary.Write(&b, binary.LittleEndian, uint16(0))
		binary.Write(&b, binary.LittleEndian, valueLen)
		binary.Write(&b, binary.LittleEndian, typ)
		b.Write(utf(key))
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		b.Write(value)
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		b.Write(children)
		raw := b.Bytes()
		binary.LittleEndian.PutUint16(raw, uint16(len(raw)))
		return raw
	}
	var entries []byte
	for _, pair := range [][2]string{{"FileDescription", "Share Your Terminal"}, {"ProductName", "Share Your Terminal"}, {"FileVersion", version}, {"ProductVersion", version}, {"LegalCopyright", "MIT License"}, {"OriginalFilename", "share-your-terminal.exe"}} {
		v := utf(pair[1])
		entries = append(entries, block(pair[0], v, nil, uint16(len(v)/2), 1)...)
	}
	table := block("040904b0", nil, entries, 0, 1)
	stringsBlock := block("StringFileInfo", nil, table, 0, 1)
	translation := block("Translation", []byte{9, 4, 0xb0, 4}, nil, 4, 0)
	vars := block("VarFileInfo", nil, translation, 0, 1)
	payload := block("VS_VERSION_INFO", fixed.Bytes(), append(stringsBlock, vars...), 52, 0)
	// Three directory levels: RT_VERSION / ID 1 / en-US; one data entry.
	data := make([]byte, 88)
	for _, off := range []int{0, 24, 48} {
		binary.LittleEndian.PutUint16(data[off+14:], 1)
	}
	for _, p := range [][3]uint32{{16, 16, 0x80000018}, {40, 1, 0x80000030}, {64, 0x409, 72}} {
		binary.LittleEndian.PutUint32(data[p[0]:], p[1])
		binary.LittleEndian.PutUint32(data[p[0]+4:], p[2])
	}
	binary.LittleEndian.PutUint32(data[72:], 88)
	binary.LittleEndian.PutUint32(data[76:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(data[80:], 1200)
	data = append(data, payload...)
	machine := uint16(0x8664)
	reloc := uint16(3)
	if arch == "arm64" {
		machine = 0xaa64
		reloc = 2
	}
	// File header + section header, data, one ADDR32NB relocation and symbol.
	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, machine)
	binary.Write(&out, binary.LittleEndian, uint16(1))
	binary.Write(&out, binary.LittleEndian, uint32(0))
	binary.Write(&out, binary.LittleEndian, uint32(60+len(data)+10))
	binary.Write(&out, binary.LittleEndian, uint32(1))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	name := make([]byte, 8)
	copy(name, ".rsrc")
	out.Write(name)
	binary.Write(&out, binary.LittleEndian, uint32(0))
	binary.Write(&out, binary.LittleEndian, uint32(0))
	binary.Write(&out, binary.LittleEndian, uint32(len(data)))
	binary.Write(&out, binary.LittleEndian, uint32(60))
	binary.Write(&out, binary.LittleEndian, uint32(60+len(data)))
	binary.Write(&out, binary.LittleEndian, uint32(0))
	binary.Write(&out, binary.LittleEndian, uint16(1))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint32(0x40000040))
	out.Write(data)
	binary.Write(&out, binary.LittleEndian, uint32(72))
	binary.Write(&out, binary.LittleEndian, uint32(0))
	binary.Write(&out, binary.LittleEndian, reloc)
	out.Write(name)
	binary.Write(&out, binary.LittleEndian, uint32(0))
	binary.Write(&out, binary.LittleEndian, int16(1))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	out.WriteByte(3)
	out.WriteByte(0)
	binary.Write(&out, binary.LittleEndian, uint32(4))
	return out.Bytes(), nil
}

// FileMeasurement includes exact physical size for every delivered file.
type FileMeasurement struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

func measure(path string) (FileMeasurement, error) {
	b, e := ReadFile(path, 1<<30)
	if e != nil {
		return FileMeasurement{}, e
	}
	return FileMeasurement{Digest(b), int64(len(b))}, nil
}
func writeAsset(path string, b []byte) error {
	if int64(len(b)) > 1<<30 {
		return rejected
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if e = controller.ProtectNewFile(f); e != nil {
		f.Close()
		return e
	}
	_, e = f.Write(b)
	if e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	return f.Close()
}

// AddWindowsVersion writes a new PE with a real resource section before any
// signature is applied. Go's overlay does not support syso content reads, so the
// deterministic resource transformation is explicit and measured separately.
func AddWindowsVersion(input, output, arch, version string) error {
	raw, e := ReadFile(input, 1<<30)
	if e != nil || len(raw) < 0x40 {
		return rejected
	}
	peOffset := int(binary.LittleEndian.Uint32(raw[0x3c:]))
	if peOffset < 64 || peOffset+24 > len(raw) || string(raw[peOffset:peOffset+4]) != "PE\x00\x00" {
		return rejected
	}
	coff := peOffset + 4
	count := int(binary.LittleEndian.Uint16(raw[coff+2:]))
	optionalSize := int(binary.LittleEndian.Uint16(raw[coff+16:]))
	optional := coff + 20
	table := optional + optionalSize
	if optionalSize < 240 || table+40*(count+1) > len(raw) || binary.LittleEndian.Uint16(raw[optional:]) != 0x20b {
		return rejected
	}
	fileAlign := binary.LittleEndian.Uint32(raw[optional+36:])
	sectionAlign := binary.LittleEndian.Uint32(raw[optional+32:])
	if fileAlign == 0 || sectionAlign == 0 {
		return rejected
	}
	align := func(n, a uint32) uint32 { return (n + a - 1) / a * a }
	firstRaw := uint32(len(raw))
	maxVA := uint32(0)
	for i := 0; i < count; i++ {
		off := table + i*40
		size := binary.LittleEndian.Uint32(raw[off+16:])
		start := binary.LittleEndian.Uint32(raw[off+20:])
		if start != 0 && start < firstRaw {
			firstRaw = start
		}
		virtual := binary.LittleEndian.Uint32(raw[off+12:]) + align(binary.LittleEndian.Uint32(raw[off+8:]), sectionAlign)
		if virtual > maxVA {
			maxVA = virtual
		}
		if uint64(start)+uint64(size) > uint64(len(raw)) {
			return rejected
		}
	}
	if table+40*(count+1) > int(firstRaw) {
		return errors.New("PE headers have no resource section capacity")
	}
	object, e := WindowsResource(arch, version)
	if e != nil {
		return e
	}
	size := int(binary.LittleEndian.Uint32(object[36:]))
	if len(object) < 60+size {
		return rejected
	}
	resource := append([]byte(nil), object[60:60+size]...)
	va := align(maxVA, sectionAlign)
	binary.LittleEndian.PutUint32(resource[72:], va+88)
	start := align(uint32(len(raw)), fileAlign)
	rawSize := align(uint32(len(resource)), fileAlign)
	out := make([]byte, int(start+rawSize))
	copy(out, raw)
	copy(out[start:], resource)
	header := out[table+count*40 : table+(count+1)*40]
	copy(header, ".rsrc")
	binary.LittleEndian.PutUint32(header[8:], uint32(len(resource)))
	binary.LittleEndian.PutUint32(header[12:], va)
	binary.LittleEndian.PutUint32(header[16:], rawSize)
	binary.LittleEndian.PutUint32(header[20:], start)
	binary.LittleEndian.PutUint32(header[36:], 0x40000040)
	binary.LittleEndian.PutUint16(out[coff+2:], uint16(count+1))
	binary.LittleEndian.PutUint32(out[optional+56:], align(va+uint32(len(resource)), sectionAlign))
	binary.LittleEndian.PutUint32(out[optional+64:], 0)
	binary.LittleEndian.PutUint32(out[optional+112+2*8:], va)
	binary.LittleEndian.PutUint32(out[optional+112+2*8+4:], uint32(len(resource)))
	return writeAsset(output, out)
}
