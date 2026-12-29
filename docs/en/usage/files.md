# File Transfer

A consented `share-your-terminal host` provides SFTP v3 and modern SFTP-based SCP when the configuration allows it. Helpers use their own standard `scp` and `sftp` with the same `-J` option as `ssh`; for the prerequisites (registered public key, one-time known_hosts, direct reach to the gateway port), see [Helper SSH access](ssh.md). The platform management interface does not provide paths, contents, commands, history or connection templates. Legacy `scp -O` is not listed as a supported entry point.

## Usage

The domain, port, session ID and paths below are all synthetic placeholders.

```sh
# 上传到被控端
scp -J relay.example:2222 ./report.txt share-your-terminal-k7m2p9x4qa:'报告 space.txt'
# 从被控端下载
scp -J relay.example:2222 share-your-terminal-k7m2p9x4qa:'/home/target/报告 space.txt' ./
# 交互式 SFTP
sftp -J relay.example:2222 share-your-terminal-k7m2p9x4qa
```

(The comments read: upload to the target; download from the target; interactive SFTP. The file name `报告 space.txt` deliberately contains non-ASCII characters and a space.)

When the gateway port is 22, write `-J relay.example`. Remote paths are interpreted by the target system, and the permissions are those of the target's current account.

## The helper decides where downloads are saved

P09 removed this project's own downloader (`share-your-terminal connect --action download`). Where a download is saved on the helper's machine, file name checks and overwrite behavior are now handled by OpenSSH's `scp`/`sftp` themselves and are no longer guaranteed by this project. The target still cannot open any channel toward the helper: both the gateway and the inner side reject server-initiated channels, agent, X11 and reverse forwarding. The tests additionally use the system `scp` to verify that a malicious remote file name is not written outside the destination directory; this is OpenSSH's own check.

## Target behavior and coverage

Target SFTP writes perform only the offset/bytes specified by the helper; an interruption keeps a reportable partial file and does not automatically rename or resume. Windows SFTP regular file handles use read/write/delete sharing, so after a rename, fstat/ftruncate still refer to the original object and do not rewrite a new replacement object at the old path. Sharing delete does not add DELETE access; create, read-only attribute, EXCL and TRUNC semantics are preserved.

SFTP records protocol operations, aggregate bytes and results. exec keeps separate stdout/stderr and the exact exit status; PTY/ConPTY keeps the merged terminal stream and the close status, and does not parse carriage returns into a complete command audit. The single ActivityStore lives only in target memory, with at most 10,000 entries/16 MiB/64 KiB per entry, 32 subscriptions and a queue of 128 per subscription, all counted against a shared budget. Truncation, eviction, producer drops and slow-subscriber gaps are shown explicitly; a fallback seq=0/truncated indicates a gap and cannot be treated as complete history. Observation saturation does not change the actual transfer, stdout/stderr or process joins.

Arbitrary shells, child processes and mmap file access do not go through SFTP, so no claim of a complete file read audit can be made.

## Verification status

SFTP and modern SCP (including 1 GiB transfers in both directions) previously passed acceptance on macOS and a Windows 10 virtual machine with the private.7 candidate, when helpers used the since-removed connection bundle method. After P09 switched to the system OpenSSH `-J` method, the automated cases cover the system `scp`/`sftp` (skipped, and reported as skipped, when no OpenSSH client is installed); native (real-device) acceptance ran once on the final candidate `0.1.0-private.8`, on macOS and on a Windows virtual machine (elevated); a standard Windows account and a manual desktop console have not been accepted yet. For the historical records, see P04 verification and the private.7 acceptance record.
