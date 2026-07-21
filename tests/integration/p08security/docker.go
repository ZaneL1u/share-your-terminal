package p08security

type DockerReport struct {
	DockerVersion         string          `json:"docker_version"`
	BrowserCertificateSHA string          `json:"browser_certificate_sha256"`
	CandidateID           string          `json:"candidate_id"`
	ArchiveSHA            string          `json:"archive_sha256"`
	ImageID               string          `json:"loaded_image_id"`
	Arch                  string          `json:"arch"`
	CompressedBytes       int64           `json:"compressed_layer_bytes"`
	ClientSHA             string          `json:"client_sha256"`
	BootstrapSHA          string          `json:"bootstrap_sha256"`
	ManifestSHA           string          `json:"manifest_sha256"`
	Cases                 map[string]bool `json:"cases"`
	Cleaned               bool            `json:"cleaned"`
	FilesUnchanged        bool            `json:"files_unchanged"`
	Limitations           []string        `json:"limitations"`
}

func DockerCases() []string {
	return []string{"native-arm64-daemon", "oci-index", "oci-platform", "oci-layer-digest", "compressed-image-budget", "loaded-platform", "actual-frozen-server-serve", "actual-frozen-cli-health", "actual-docker-healthy", "restarted-frozen-cli-health", "restarted-docker-healthy", "one-time-admin-claim", "frozen-publisher-origin", "actual-frozen-bootstrap-download", "frozen-controller-exact-streams-status", "frozen-target-standard-sftp", "reverse-channel-rejection", "unknown-exec-started", "unknown-exec-not-success", "interrupted-file-not-success", "same-process-identity-retained", "unknown-exec-zero-replay", "unknown-file-write-result", "unknown-file-zero-replay", "one-new-explicit-command", "management-response-_", "management-response-_api_config", "management-response-_api_session-status", "api-html-logs-volume-layer-secret-scan", "bounded-host-output", "bounded-host-streams", "target-stop-grant-cleanup", "frozen-files-unchanged", "actual-server-stdio-captured", "loaded-server-binary", "actual-browser-dom-storage-api-console-scan"}
}
