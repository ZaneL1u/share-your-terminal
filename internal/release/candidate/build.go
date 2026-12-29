package candidate

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"debug/buildinfo"
	"debug/pe"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

// BuildConfig requires explicit coordinator-selected source, commit and outputs.
// Fixture marks an isolated synthetic repository, never a dirty product build.
type BuildConfig struct {
	Wave             string
	Harness          string
	Environment      string
	SourceDir        string
	Commit           string
	Version          string
	Output           string
	DocumentationDir string
	CARoots          string
	Fixture          bool
}

// BuildRecord is frozen before any signing or packaging. A failed attempt remains
// inspectable, and an existing output directory is never overwritten or resumed.
type BuildRecord struct {
	Binding       model.P08Binding           `json:"binding"`
	Schema        int                        `json:"schema_version"`
	Source        Source                     `json:"source"`
	SourceDir     string                     `json:"source_dir"`
	Version       string                     `json:"version"`
	Toolchain     string                     `json:"toolchain"`
	Parameters    []string                   `json:"parameters"`
	Fixture       bool                       `json:"isolated_fixture"`
	BinaryFiles   map[string]FileMeasurement `json:"binary_files"`
	ExtraInputs   map[string]string          `json:"extra_inputs"`
	Documentation FileMeasurement            `json:"documentation"`
}

// ArtifactRecord maps the common envelope to physical immutable files. The
// common manifest digest identifies the manifest index; each P05 manifest remains
// the exact original eleven-line schema and is individually signed.
type ArtifactRecord struct {
	BootstrapURL    string                   `json:"bootstrap_url"`
	ID              string                   `json:"id"`
	Binary          string                   `json:"binary"`
	Archive         string                   `json:"archive"`
	Manifest        string                   `json:"manifest"`
	Signature       string                   `json:"signature"`
	Bootstrap       string                   `json:"bootstrap"`
	Launcher        string                   `json:"launcher"`
	SigningProof    string                   `json:"signing_proof"`
	SigningIdentity model.P08SigningIdentity `json:"signing_identity"`
}

// Record is a closed immutable release inventory. Only public policy is included.
type Record struct {
	Run          model.P08ReleaseRun        `json:"release_run"`
	Decision     model.P08ReleaseDecision   `json:"release_decision"`
	Schema       int                        `json:"schema_version"`
	Candidate    model.P08Candidate         `json:"candidate"`
	Build        BuildRecord                `json:"build"`
	PublicKeyPEM string                     `json:"public_key_pem"`
	Publisher    string                     `json:"publisher"`
	Artifacts    []ArtifactRecord           `json:"artifact_records"`
	Files        map[string]FileMeasurement `json:"files"`
	Limitations  []string                   `json:"limitations"`
}

func randomID() string {
	var b [24]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic("system random unavailable")
	}
	return hex.EncodeToString(b[:])
}

// Prepare builds six actual Go clients and two actual Linux servers. It embeds
// VCS metadata from the clean accepted checkout and verifies it in every output.
// Node runs only in the explicit documentation preparation step, outside product.
func Prepare(ctx context.Context, c BuildConfig) (BuildRecord, error) {
	var r BuildRecord
	canonical, e := filepath.EvalSymlinks(c.SourceDir)
	if e != nil {
		return r, e
	}
	c.SourceDir = canonical
	if !filepath.IsAbs(c.SourceDir) || !filepath.IsAbs(c.Output) || !release.ValidVersion(c.Version) || runtime.Version() != "go1.26.12" {
		return r, rejected
	}
	if strings.HasPrefix(c.Output, c.SourceDir+string(filepath.Separator)) && !strings.Contains(c.Output, string(filepath.Separator)+"dist"+string(filepath.Separator)) {
		return r, rejected
	}
	s, e := Snapshot(ctx, c.SourceDir, c.Commit)
	if e != nil {
		return r, e
	}
	if c.Fixture {
		marker, e := ReadFile(filepath.Join(c.SourceDir, "SYNTHETIC-RELEASE-FIXTURE"), 4096)
		if e != nil || string(marker) != "isolated synthetic release fixture; never production\n" {
			return r, rejected
		}
	} else {
		module, e := ReadFile(filepath.Join(c.SourceDir, "go.mod"), 65536)
		if e != nil || !bytes.HasPrefix(module, []byte("module github.com/ZaneL1u/share-your-terminal\n")) {
			return r, rejected
		}
	}
	if _, e = command(ctx, c.SourceDir, ToolEnvironment(), "go", "mod", "verify"); e != nil {
		return r, errors.New("dependency integrity verification failed")
	}
	if e = controller.PrivateDirectory(c.Output); e != nil {
		return r, errors.New("candidate output already exists or unavailable")
	}
	if e = controller.CheckDirectory(c.Output); e != nil {
		return r, e
	}
	r = BuildRecord{Schema: 1, Source: s, SourceDir: c.SourceDir, Version: c.Version, Toolchain: runtime.Version(), Fixture: c.Fixture, Parameters: BuildParameters(c.Version), BinaryFiles: map[string]FileMeasurement{}, ExtraInputs: map[string]string{}}
	docs, e := directoryArchive(c.DocumentationDir)
	if e != nil {
		return r, e
	}
	if e = writeAsset(filepath.Join(c.Output, "documentation.tar.gz"), docs); e != nil {
		return r, e
	}
	r.Documentation = FileMeasurement{Digest(docs), int64(len(docs))}
	r.ExtraInputs["external/documentation-build"] = Digest(docs)
	roots, e := ReadFile(c.CARoots, 8<<20)
	if e != nil {
		return r, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(roots) {
		return r, errors.New("explicit CA bundle required")
	}
	r.ExtraInputs["external/ca-bundle"] = Digest(roots)
	if e = writeAsset(filepath.Join(c.Output, "ca-bundle.pem"), roots); e != nil {
		return r, e
	}
	goLicense, e := toolchainLicense(ctx, c.SourceDir)
	if e != nil {
		return r, e
	}
	r.ExtraInputs["external/go-toolchain-license"] = Digest(goLicense)
	docInventory, e := InspectDocumentation(c.SourceDir, filepath.Join(c.SourceDir, "node_modules"))
	if e != nil {
		return r, e
	}
	docInventoryBytes, e := encode(docInventory)
	if e != nil {
		return r, e
	}
	r.ExtraInputs["external/documentation-dependencies"] = Digest(docInventoryBytes)

	inputs := map[string]string{}
	for k, v := range s.Inputs {
		inputs[k] = v
	}
	for k, v := range r.ExtraInputs {
		inputs[k] = v
	}
	r.Binding = model.P08Binding{CandidateID: "candidate-" + randomID(), Commit: s.Commit, Clean: true, BuildInputs: inputs, HarnessSHA256: c.Harness, EnvironmentSHA256: c.Environment, Wave: c.Wave, Nonce: randomID()}
	if model.ValidateP08Binding(r.Binding, c.Wave, c.Harness, c.Environment) != nil {
		return r, rejected
	}
	for _, osName := range []string{"darwin", "windows", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			id := osName + "-" + arch
			name := "share-your-terminal-" + id
			if osName == "windows" {
				name += ".exe"
			}
			args := []string{"build", "-mod=readonly", "-trimpath", "-buildvcs=true", versionLDFlags(c.Version), "-o", filepath.Join(c.Output, name)}
			if osName == "windows" {
				args[len(args)-1] = filepath.Join(c.Output, "raw-"+name)
			}
			args = append(args, "./cmd/syt")
			env := append(ToolEnvironment(), "GOOS="+osName, "GOARCH="+arch)
			if _, e = command(ctx, c.SourceDir, env, "go", args...); e != nil {
				return r, fmt.Errorf("client %s build failed: %w", id, e)
			}
			if osName == "windows" {
				if e = AddWindowsVersion(filepath.Join(c.Output, "raw-"+name), filepath.Join(c.Output, name), arch, c.Version); e != nil {
					return r, e
				}
			}
			if e = verifyBinary(filepath.Join(c.Output, name), c.Commit, osName, arch); e != nil {
				return r, e
			}
			// The isolated synthetic fixture has no CLI package to link a version into.
			if !c.Fixture && osName == runtime.GOOS && arch == runtime.GOARCH {
				if e = verifyVersionOutput(ctx, filepath.Join(c.Output, name), "share-your-terminal", c.Version); e != nil {
					return r, e
				}
			}
			r.BinaryFiles[name], e = measure(filepath.Join(c.Output, name))
			if e != nil {
				return r, e
			}
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		name := "share-your-terminal-server-linux-" + arch
		args := []string{"build", "-mod=readonly", "-trimpath", "-buildvcs=true", versionLDFlags(c.Version), "-o", filepath.Join(c.Output, name), "./cmd/syt-server"}
		if _, e = command(ctx, c.SourceDir, append(ToolEnvironment(), "GOOS=linux", "GOARCH="+arch), "go", args...); e != nil {
			return r, e
		}
		if e = verifyBinary(filepath.Join(c.Output, name), c.Commit, "linux", arch); e != nil {
			return r, e
		}
		r.BinaryFiles[name], e = measure(filepath.Join(c.Output, name))
		if e != nil {
			return r, e
		}
	}
	if _, e = command(ctx, c.SourceDir, ToolEnvironment(), "go", "mod", "verify"); e != nil {
		return r, errors.New("dependency changed during candidate build")
	}
	after, e := Snapshot(ctx, c.SourceDir, c.Commit)
	if e != nil || !equalSource(s, after) {
		return r, errors.New("source changed during candidate construction")
	}
	if e = writeJSON(filepath.Join(c.Output, "build-record.json"), r); e != nil {
		return r, e
	}
	return r, nil
}

// BuildParameters is the only accepted current recipe. The release version is
// linked into both programs, so records with the historical dev recipe are not
// current candidates.
func BuildParameters(version string) []string {
	return []string{"-mod=readonly", "-trimpath", "-buildvcs=true", versionLDFlags(version), "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=", "GOENV=off", "GOEXPERIMENT=", "GOAMD64=v1", "GOARM64=v8.0"}
}

func versionLDFlags(version string) string {
	return "-ldflags=-s -w -X " + cli.VersionSymbol + "=" + version
}

// verifyVersionOutput runs a host-native build once with an empty environment
// and requires the exact version line, an empty stderr and exit 0.
func verifyVersionOutput(ctx context.Context, path, program, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, path, "version")
	c.Env = []string{}
	c.Dir = filepath.Dir(path)
	c.WaitDelay = 5 * time.Second
	var stdout, stderr boundedBuffer
	c.Stdout, c.Stderr = &stdout, &stderr
	if e := c.Run(); e != nil || stdout.exceeded || stderr.exceeded || stdout.String() != program+" "+version+"\n" || stderr.Len() != 0 {
		return errors.New("built program does not report the candidate version")
	}
	return nil
}

func verifyBinary(path, commit, osName, arch string) error {
	info, e := buildinfo.ReadFile(path)
	if e != nil || info.GoVersion != "go1.26.12" {
		return rejected
	}
	settings := map[string]string{}
	for _, v := range info.Settings {
		settings[v.Key] = v.Value
	}
	if settings["vcs.revision"] != commit || settings["vcs.modified"] != "false" || settings["GOOS"] != osName || settings["GOARCH"] != arch || settings["CGO_ENABLED"] != "0" {
		return errors.New("binary lacks exact clean accepted VCS build identity")
	}
	if osName == "windows" {
		f, e := pe.Open(path)
		if e != nil {
			return e
		}
		defer f.Close()
		s := f.Section(".rsrc")
		if s == nil {
			return errors.New("Windows version resource missing")
		}
		b, e := s.Data()
		if e != nil || !bytes.Contains(b, []byte{'V', 0, 'S', 0, '_', 0, 'V', 0, 'E', 0, 'R', 0, 'S', 0, 'I', 0, 'O', 0, 'N', 0}) {
			return rejected
		}
	}
	return nil
}
func directoryArchive(root string) ([]byte, error) {
	if !filepath.IsAbs(root) {
		return nil, rejected
	}
	files := map[string][]byte{}
	total := int64(0)
	e := filepath.WalkDir(root, func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(root, path)
		if e != nil || !safeRelative(filepath.ToSlash(rel)) {
			return rejected
		}
		b, e := ReadFile(path, 16<<20)
		if e != nil {
			return e
		}
		total += int64(len(b))
		if total > 128<<20 || len(files) >= 2048 {
			return rejected
		}
		files[filepath.ToSlash(rel)] = b
		return nil
	})
	if e != nil || len(files) == 0 {
		return nil, rejected
	}
	raw, e := tarBytes(files, nil)
	if e != nil {
		return nil, e
	}
	return gzipBytes(raw)
}

// SigningImport is a protected native-signing handoff selected by the maintainer,
// never a newest-file search. Signed bytes are copied only after policy matching.
type SigningImport struct {
	Binary   string                   `json:"binary"`
	Proof    string                   `json:"proof"`
	Identity model.P08SigningIdentity `json:"identity"`
}
type FreezeConfig struct {
	Directory   string
	Policy      release.PublisherPolicy
	PrivateKey  *rsa.PrivateKey
	Wave        string
	Harness     string
	Environment string
	BaseURL     string
	Signing     map[string]SigningImport
}

// Freeze packages only the prepared bytes, then computes final digests, signs
// original P05 manifests and records all outputs. It never rebuilds implicitly.
func Freeze(ctx context.Context, c FreezeConfig) (Record, error) {
	var record Record
	if controller.CheckDirectory(c.Directory) != nil || c.Policy.Validate() != nil || c.Wave == "" || len(c.Harness) != 64 || len(c.Environment) != 64 {
		return record, rejected
	}
	raw, e := ReadFile(filepath.Join(c.Directory, "build-record.json"), 2<<20)
	if e != nil {
		return record, e
	}
	var build BuildRecord
	if DecodeBuildRecord(raw, &build) != nil || build.Schema != 1 || len(build.BinaryFiles) != 8 {
		return record, rejected
	}
	source, e := Snapshot(ctx, build.SourceDir, build.Source.Commit)
	if e != nil || !equalSource(source, build.Source) {
		return record, rejected
	}
	production := c.Policy.Mode == release.Production
	if build.Fixture && production {
		return record, errors.New("isolated fixture cannot become production")
	}
	if _, e = os.Lstat(filepath.Join(c.Directory, "candidate.json")); !os.IsNotExist(e) {
		return record, errors.New("candidate already frozen")
	}
	// Marker prevents ambiguous continuation after any interrupted freeze.
	if e = writeNew(filepath.Join(c.Directory, "freeze-started"), []byte("exclusive freeze; failed partial output must not be reused\n")); e != nil {
		return record, e
	}
	bind := build.Binding
	if bind.Wave != c.Wave || bind.HarnessSHA256 != c.Harness || bind.EnvironmentSHA256 != c.Environment {
		return record, rejected
	}
	publisher := "test"
	if production {
		publisher = "production"
	}
	candidate := model.P08Candidate{Schema: 1, Version: build.Version, Toolchain: build.Toolchain, Publisher: publisher, Binding: bind, DocumentationSHA256: build.Documentation.SHA256, Artifacts: []model.P08Artifact{}, Images: map[string]string{}}
	pubDER, e := x509.MarshalPKIXPublicKey(c.Policy.PublicKey)
	if e != nil {
		return record, e
	}
	record = Record{Schema: 1, Candidate: candidate, Build: build, PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})), Publisher: c.Policy.Publisher, Artifacts: []ArtifactRecord{}, Files: map[string]FileMeasurement{}, Limitations: []string{"private candidate; not public-ready", "native execution and default security-environment acceptance pending", "hosted CI and actual >24h active/idle evidence pending"}}
	if build.Fixture {
		record.Limitations = append(record.Limitations, "isolated synthetic fixture; not a product candidate")
	}
	documentation, e := InspectDocumentation(build.SourceDir, filepath.Join(build.SourceDir, "node_modules"))
	if e != nil {
		return record, e
	}
	documentationBytes, e := encode(documentation)
	if e != nil || Digest(documentationBytes) != build.ExtraInputs["external/documentation-dependencies"] {
		return record, rejected
	}
	goLicense, e := toolchainLicense(ctx, build.SourceDir)
	if e != nil || Digest(goLicense) != build.ExtraInputs["external/go-toolchain-license"] {
		return record, rejected
	}
	binaryPaths, e := signingInventoryPaths(c.Directory, c.Signing)
	if e != nil {
		return record, e
	}
	sbom, licenses, e := moduleInventory(ctx, build.SourceDir, build.Source.Commit, binaryPaths)
	if e != nil {
		return record, e
	}
	if e = writeNew(filepath.Join(c.Directory, "sbom.json"), sbom); e != nil {
		return record, e
	}
	if e = writeNew(filepath.Join(c.Directory, "licenses.json"), licenses); e != nil {
		return record, e
	}
	provenance, _ := encode(map[string]any{"schema_version": 1, "source": build.Source, "toolchain": build.Toolchain, "parameters": build.Parameters, "external_inputs": build.ExtraInputs, "isolated_fixture": build.Fixture, "builder": "scripts/release candidate prepare"})
	if e = writeNew(filepath.Join(c.Directory, "provenance.json"), provenance); e != nil {
		return record, e
	}
	manifests := map[string]string{}
	for _, osName := range []string{"darwin", "windows", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			id := osName + "-" + arch
			binaryName := "share-your-terminal-" + id
			exeName := "share-your-terminal"
			if osName == "windows" {
				binaryName += ".exe"
				exeName += ".exe"
			}
			b, e := ReadFile(filepath.Join(c.Directory, binaryName), 1<<30)
			if e != nil {
				return record, e
			}
			if m := build.BinaryFiles[binaryName]; m.SHA256 != Digest(b) || m.Bytes != int64(len(b)) {
				return record, rejected
			}
			ar := ArtifactRecord{ID: id, Binary: binaryName, Archive: "share-your-terminal-" + id + ".zip", Manifest: id + ".manifest", Signature: id + ".manifest.sig", Bootstrap: id + ".bootstrap.sh", Launcher: id + ".launcher.txt"}
			if osName == "windows" {
				ar.Bootstrap = id + ".bootstrap.ps1"
			}
			// OS code signing (Authenticode, Developer ID and notarization) is
			// optional: the trust root is the publisher-signed manifest. When a
			// signature is supplied it must still verify against this build.
			signed, has := c.Signing[id]
			if osName != "linux" {
				if has {
					if signed.Identity.Class != publisher || signed.Identity.Provider == "fixture" {
						return record, rejected
					}
					sr, e := ReadPrivateEvidence(signed.Proof, 16<<20)
					if e != nil {
						return record, e
					}
					var proof SigningProof
					if DecodeSigningProof(sr, &proof) != nil {
						return record, rejected
					}
					final, e := ReadFile(signed.Binary, 1<<30)
					if e != nil || proof.Sidecar.Signing.InputSHA256 != Digest(b) {
						return record, rejected
					}
					// Native signing imports must already refer to this prepared build. A fresh
					// envelope is never substituted over an old candidate or harness label.
					pb := proof.Sidecar.Binding
					if !reflect.DeepEqual(pb, bind) {
						return record, rejected
					}
					if ValidateProof(proof, pb, id, final, signed.Identity, production) != nil {
						return record, rejected
					}
					b = final
					ar.Binary = "signed-" + binaryName
					if e = writeAsset(filepath.Join(c.Directory, ar.Binary), b); e != nil {
						return record, e
					}
					ar.SigningProof = id + ".signing.json"
					ar.SigningIdentity = signed.Identity
					if e = writeNew(filepath.Join(c.Directory, ar.SigningProof), sr); e != nil {
						return record, e
					}
				} else {
					record.Limitations = append(record.Limitations, id+": no optional OS code signature; SmartScreen, Gatekeeper or antivirus may warn")
				}
			}
			archive, e := zipBytes(exeName, b)
			if e != nil {
				return record, e
			}
			if e = writeAsset(filepath.Join(c.Directory, ar.Archive), archive); e != nil {
				return record, e
			}
			m := release.Manifest{Publisher: c.Policy.Publisher, Version: build.Version, OS: osName, Arch: arch, Asset: ar.Archive, Size: int64(len(archive)), SHA256: Digest(archive), BinarySize: int64(len(b)), BinarySHA256: Digest(b)}
			manifest, e := m.Encode()
			if e != nil {
				return record, e
			}
			sig, e := release.SignManifest(manifest, c.PrivateKey, c.Policy)
			if e != nil {
				return record, e
			}
			if e = writeNew(filepath.Join(c.Directory, ar.Manifest), manifest); e != nil {
				return record, e
			}
			if e = writeNew(filepath.Join(c.Directory, ar.Signature), sig); e != nil {
				return record, e
			}
			manifests[ar.Manifest] = Digest(manifest)
			templateName := "bootstrap.sh"
			if osName == "windows" {
				templateName = "bootstrap.ps1"
			}
			template, e := ReadFile(filepath.Join(build.SourceDir, "scripts/bootstrap", templateName), 65536)
			if e != nil {
				return record, e
			}
			script, e := release.RenderBootstrap(template, c.Policy, release.Expectation{Version: build.Version, OS: osName, Arch: arch, Asset: ar.Archive})
			if e != nil {
				return record, e
			}
			p := c.Policy
			p.ScriptSHA256 = Digest(script)
			ar.BootstrapURL = strings.TrimSuffix(c.BaseURL, "/") + "/" + ar.Bootstrap
			launcher, e := release.TrustedLauncher(script, ar.BootstrapURL, p, osName)
			if e != nil {
				return record, e
			}
			if e = writeNew(filepath.Join(c.Directory, ar.Bootstrap), script); e != nil {
				return record, e
			}
			if e = writeNew(filepath.Join(c.Directory, ar.Launcher), []byte(launcher+"\n")); e != nil {
				return record, e
			}
			candidate.Artifacts = append(candidate.Artifacts, model.P08Artifact{ID: id, OS: osName, Arch: arch, SHA256: Digest(archive), Bytes: int64(len(archive)), BinarySHA256: Digest(b), BinaryBytes: int64(len(b)), BootstrapSHA256: Digest(script), SBOMSHA256: Digest(sbom), ProvenanceSHA256: Digest(provenance), Publisher: publisher, ManifestSignatureSHA256: Digest(sig)})
			record.Artifacts = append(record.Artifacts, ar)
		}
	}
	roots, e := ReadFile(filepath.Join(c.Directory, "ca-bundle.pem"), 8<<20)
	if e != nil || Digest(roots) != build.ExtraInputs["external/ca-bundle"] {
		return record, rejected
	}
	for _, arch := range []string{"amd64", "arm64"} {
		name := "share-your-terminal-server-linux-" + arch
		b, e := ReadFile(filepath.Join(c.Directory, name), 1<<30)
		if e != nil || Digest(b) != build.BinaryFiles[name].SHA256 {
			return record, rejected
		}
		image, hash, e := OCIImage(b, roots, arch, build.Version, source.Commit)
		if e != nil {
			return record, e
		}
		if e = writeAsset(filepath.Join(c.Directory, name+".oci.tar"), image); e != nil {
			return record, e
		}
		candidate.Images["linux/"+arch] = hash
	}
	index, e := encode(manifests)
	if e != nil {
		return record, e
	}
	if e = writeNew(filepath.Join(c.Directory, "manifest-index.json"), index); e != nil {
		return record, e
	}
	candidate.ManifestSHA256 = Digest(index)
	for i := range candidate.Artifacts {
		candidate.Artifacts[i].ManifestSHA256 = candidate.ManifestSHA256
	}
	record.Candidate = candidate
	entries, e := os.ReadDir(c.Directory)
	if e != nil {
		return record, e
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return record, rejected
		}
		m, e := measure(filepath.Join(c.Directory, entry.Name()))
		if e != nil {
			return record, e
		}
		record.Files[entry.Name()] = m
	}
	record.Run = model.P08ReleaseRun{Schema: 1, SourceCommit: source.Commit, Toolchain: build.Toolchain, Stage: "private_candidate", ArtifactRefs: map[string]string{}, EvidenceRefs: map[string]string{}, SigningApprovalRef: "", FailureCode: ""}
	for name, m := range record.Files {
		if strings.HasSuffix(name, ".zip") || strings.HasSuffix(name, ".oci.tar") {
			record.Run.ArtifactRefs[name] = m.SHA256
		} else {
			record.Run.EvidenceRefs[name] = m.SHA256
		}
	}
	record.Decision = model.P08ReleaseDecision{Schema: 1, CandidateID: bind.CandidateID, Level: "private_candidate", Limitations: append([]string(nil), record.Limitations...)}
	if e = VerifyRecord(ctx, c.Directory, record, production); e != nil {
		return record, e
	}
	if e = writeJSON(filepath.Join(c.Directory, "candidate.json"), record); e != nil {
		return record, e
	}
	return record, nil
}

// VerifyRecord independently reconstructs source and every delivered byte. It
// neither rebuilds nor rewrites frozen outputs and rejects extra/missing files.
func VerifyRecord(ctx context.Context, dir string, r Record, production bool) error {
	if r.Schema != 1 || r.Build.Schema != 1 || len(r.Artifacts) != 6 || len(r.Candidate.Images) != 2 || production && (r.Candidate.Publisher != "production" || r.Build.Fixture) {
		return rejected
	}
	if r.Build.Toolchain != "go1.26.12" || !release.ValidVersion(r.Build.Version) || r.Build.Version != r.Candidate.Version || !reflect.DeepEqual(r.Build.Parameters, BuildParameters(r.Build.Version)) {
		return rejected
	}
	if model.ValidateP08ReleaseRun(r.Run, r.Build.Source.Commit, r.Build.Toolchain, false) != nil || r.Run.Stage != "private_candidate" || model.ValidateP08ReleaseDecision(r.Decision, r.Candidate.Binding.CandidateID, false, false) != nil || r.Decision.Level != "private_candidate" {
		return rejected
	}
	wantAssets := map[string]string{}
	wantEvidence := map[string]string{}
	for name, m := range r.Files {
		if strings.HasSuffix(name, ".zip") || strings.HasSuffix(name, ".oci.tar") {
			wantAssets[name] = m.SHA256
		} else {
			wantEvidence[name] = m.SHA256
		}
	}
	if !reflect.DeepEqual(wantAssets, r.Run.ArtifactRefs) || !reflect.DeepEqual(wantEvidence, r.Run.EvidenceRefs) {
		return rejected
	}
	for _, refs := range []map[string]string{r.Run.ArtifactRefs, r.Run.EvidenceRefs} {
		for name, hash := range refs {
			if r.Files[name].SHA256 != hash {
				return rejected
			}
		}
	}
	s, e := Reconstruct(ctx, r.Build.SourceDir, r.Build.Source.Commit)
	if e != nil || !equalSource(s, r.Build.Source) {
		return rejected
	}
	inputs := map[string]string{}
	for k, v := range s.Inputs {
		inputs[k] = v
	}
	for k, v := range r.Build.ExtraInputs {
		inputs[k] = v
	}
	b := r.Candidate.Binding
	if model.ValidateP08Candidate(r.Candidate, s.Commit, r.Build.Toolchain, b.Wave, b.HarnessSHA256, b.EnvironmentSHA256, inputs) != nil {
		return rejected
	}
	if len(r.Build.BinaryFiles) != 8 {
		return rejected
	}
	for name, want := range r.Build.BinaryFiles {
		got, e := measure(filepath.Join(dir, name))
		if e != nil || got != want {
			return rejected
		}
		trim := strings.TrimPrefix(name, "share-your-terminal-")
		trim = strings.TrimPrefix(trim, "server-")
		trim = strings.TrimSuffix(trim, ".exe")
		parts := strings.Split(trim, "-")
		if len(parts) != 2 || verifyBinary(filepath.Join(dir, name), r.Build.Source.Commit, parts[0], parts[1]) != nil {
			return rejected
		}
	}
	for name, want := range r.Files {
		if !safeRelative(name) || strings.Contains(name, "/") {
			return rejected
		}
		got, e := measure(filepath.Join(dir, name))
		if e != nil || got != want {
			return errors.New("candidate file changed, missing or stale final digest")
		}
	}
	actual, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, v := range actual {
		if v.Name() != "candidate.json" {
			if _, ok := r.Files[v.Name()]; !ok {
				return rejected
			}
		}
	}
	pubBlock, rest := pem.Decode([]byte(r.PublicKeyPEM))
	if pubBlock == nil || len(rest) != 0 {
		return rejected
	}
	pub, e := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if e != nil {
		return e
	}
	key, ok := pub.(*rsa.PublicKey)
	if !ok {
		return rejected
	}
	mode := release.TestCandidate
	if r.Candidate.Publisher == "production" {
		mode = release.Production
	}
	policy := release.PublisherPolicy{Publisher: r.Publisher, Mode: mode, PublicKey: key, ScriptSHA256: strings.Repeat("0", 64)}
	if policy.Validate() != nil {
		return rejected
	}
	indexRaw, e := ReadFile(filepath.Join(dir, "manifest-index.json"), 65536)
	if e != nil || Digest(indexRaw) != r.Candidate.ManifestSHA256 {
		return rejected
	}
	var index map[string]string
	if model.DecodeP08Evidence(indexRaw, &index) != nil || len(index) != 6 {
		return rejected
	}
	seen := map[string]bool{}
	for _, ar := range r.Artifacts {
		if seen[ar.ID] {
			return rejected
		}
		seen[ar.ID] = true
		parts := strings.Split(ar.ID, "-")
		if len(parts) != 2 {
			return rejected
		}
		osName, arch := parts[0], parts[1]
		manifest, e := ReadFile(filepath.Join(dir, ar.Manifest), 65536)
		if e != nil || Digest(manifest) != index[ar.Manifest] {
			return rejected
		}
		signature, e := ReadFile(filepath.Join(dir, ar.Signature), 4096)
		if e != nil {
			return e
		}
		m, e := release.VerifyManifest(manifest, signature, policy, release.Expectation{Version: r.Candidate.Version, OS: osName, Arch: arch, Asset: ar.Archive})
		if e != nil {
			return e
		}
		archive, e := ReadFile(filepath.Join(dir, ar.Archive), 1<<30)
		if e != nil || m.VerifyArchive(bytes.NewReader(archive)) != nil {
			return rejected
		}
		binaryBytes, e := ReadFile(filepath.Join(dir, ar.Binary), 1<<30)
		if e != nil || m.VerifyBinary(bytes.NewReader(binaryBytes)) != nil {
			return rejected
		}
		zr, e := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if e != nil || len(zr.File) != 1 {
			return rejected
		}
		f, e := zr.File[0].Open()
		if e != nil {
			return e
		}
		inner, e := io.ReadAll(io.LimitReader(f, int64(len(binaryBytes))+1))
		f.Close()
		if e != nil || !bytes.Equal(inner, binaryBytes) {
			return rejected
		}
		if ar.SigningProof != "" {
			raw, e := ReadFile(filepath.Join(dir, ar.SigningProof), 16<<20)
			if e != nil {
				return e
			}
			var proof SigningProof
			if DecodeSigningProof(raw, &proof) != nil || ValidateProof(proof, r.Candidate.Binding, ar.ID, binaryBytes, ar.SigningIdentity, production) != nil {
				return rejected
			}
		}
		found := false
		for _, a := range r.Candidate.Artifacts {
			if a.ID == ar.ID {
				found = true
				if a.SHA256 != Digest(archive) || a.BinarySHA256 != Digest(binaryBytes) || a.Bytes != int64(len(archive)) || a.BinaryBytes != int64(len(binaryBytes)) || a.ManifestSignatureSHA256 != Digest(signature) {
					return rejected
				}
				script, e := ReadFile(filepath.Join(dir, ar.Bootstrap), 65536)
				if e != nil || Digest(script) != a.BootstrapSHA256 {
					return rejected
				}
				templateName := "bootstrap.sh"
				if osName == "windows" {
					templateName = "bootstrap.ps1"
				}
				template, e := ReadFile(filepath.Join(r.Build.SourceDir, "scripts/bootstrap", templateName), 65536)
				if e != nil {
					return e
				}
				expected, e := release.RenderBootstrap(template, policy, release.Expectation{Version: r.Candidate.Version, OS: osName, Arch: arch, Asset: ar.Archive})
				if e != nil || !bytes.Equal(script, expected) {
					return rejected
				}
				launcherPolicy := policy
				launcherPolicy.ScriptSHA256 = Digest(script)
				expectedLine, e := release.TrustedLauncher(script, ar.BootstrapURL, launcherPolicy, osName)
				if e != nil {
					return e
				}
				line, e := ReadFile(filepath.Join(dir, ar.Launcher), 65536)
				if e != nil || string(line) != expectedLine+"\n" {
					return rejected
				}

				sbom, e := ReadFile(filepath.Join(dir, "sbom.json"), 16<<20)
				if e != nil || Digest(sbom) != a.SBOMSHA256 {
					return rejected
				}
				provenance, e := ReadFile(filepath.Join(dir, "provenance.json"), 16<<20)
				if e != nil || Digest(provenance) != a.ProvenanceSHA256 {
					return rejected
				}

			}
		}
		if !found {
			return rejected
		}
	}
	// Rebuild OCI manifests from the exact staged server+CA inputs independently.
	roots, e := ReadFile(filepath.Join(dir, "ca-bundle.pem"), 8<<20)
	if e != nil || Digest(roots) != r.Build.ExtraInputs["external/ca-bundle"] {
		return rejected
	}
	for _, arch := range []string{"amd64", "arm64"} {
		name := "share-your-terminal-server-linux-" + arch
		server, e := ReadFile(filepath.Join(dir, name), 1<<30)
		if e != nil {
			return e
		}
		image, hash, e := OCIImage(server, roots, arch, r.Candidate.Version, s.Commit)
		if e != nil || hash != r.Candidate.Images["linux/"+arch] {
			return rejected
		}
		actual, e := ReadFile(filepath.Join(dir, name+".oci.tar"), 1<<30)
		if e != nil || !bytes.Equal(actual, image) {
			return rejected
		}
	}
	documentation, e := InspectDocumentation(r.Build.SourceDir, filepath.Join(r.Build.SourceDir, "node_modules"))
	if e != nil {
		return e
	}
	documentationBytes, e := encode(documentation)
	if e != nil || Digest(documentationBytes) != r.Build.ExtraInputs["external/documentation-dependencies"] {
		return rejected
	}
	binaryPaths := preparedInventoryPaths(dir)
	for _, ar := range r.Artifacts {
		binaryPaths[ar.ID] = filepath.Join(dir, ar.Binary)
	}
	sbom, licenses, e := moduleInventory(ctx, r.Build.SourceDir, r.Build.Source.Commit, binaryPaths)
	if e != nil {
		return e
	}
	actualSBOM, e := ReadFile(filepath.Join(dir, "sbom.json"), 16<<20)
	if e != nil || !bytes.Equal(actualSBOM, sbom) {
		return rejected
	}
	actualLicenses, e := ReadFile(filepath.Join(dir, "licenses.json"), 16<<20)
	if e != nil || !bytes.Equal(actualLicenses, licenses) {
		return rejected
	}
	docs, e := measure(filepath.Join(dir, "documentation.tar.gz"))
	if e != nil || docs != r.Build.Documentation || docs.SHA256 != r.Candidate.DocumentationSHA256 {
		return rejected
	}
	return nil
}

// Load verifies a closed candidate record, including all referenced bytes.
func Load(ctx context.Context, dir string, production bool) (Record, error) {
	raw, e := ReadFile(filepath.Join(dir, "candidate.json"), 2<<20)
	var r Record
	if e != nil {
		return r, e
	}
	if decodeMetadata(raw, &r, 2<<20) != nil {
		return r, rejected
	}
	return r, VerifyRecord(ctx, dir, r, production)
}

func toolchainLicense(ctx context.Context, source string) ([]byte, error) {
	root, e := command(ctx, source, ToolEnvironment(), "go", "env", "GOROOT")
	if e != nil {
		return nil, e
	}
	path := strings.TrimSpace(string(root))
	if !filepath.IsAbs(path) {
		return nil, rejected
	}
	return ReadFile(filepath.Join(path, "LICENSE"), 1<<20)
}
