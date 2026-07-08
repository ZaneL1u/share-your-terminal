# Target-local SFTP core

The consenting execution factory explicitly carries `AllowSFTP`, one immutable
session-wide transfer budget, and a target-local activity sink. Authentication-only
P02 factories remain inert. File-only policy does not construct a process runner.
SFTP reports only its protocol operations; arbitrary shell/mmap access is outside
this coverage. No operation/path/payload is sent to platform management.

The maintained protocol implementation is `github.com/pkg/sftp v1.13.11`, tagged
commit `fc82c354c0d87349411e30a08bef297c9f132105` (BSD-2-Clause), plus
`github.com/kr/fs v0.1.0` (BSD-3-Clause). Its tagged release fixes unchecked extended
attribute allocation. Its Go 1.25 minimum and older x/crypto/x/sys requirements are
compatible with the retained Go 1.26.6 and existing newer x modules. Tagged source,
release and pkg.go.dev documentation were reviewed before integration. Actual
asset size/dependency and vulnerability gate results belong to the worker receipt.

The owned fixed receive buffer admits packets up to 73728 bytes and validates
length/resource-bearing fields before the library allocates. Reads and writes are
at most 65536 bytes; opaque handles at most 64 bytes; paths at most 4096 bytes.
There is one request awaiting a fully written response per channel, which bounds
the library's ordered-response backlog. The library's fixed 8 read/write workers,
one command worker and its dispatcher/controller remain finite. No allocator pool
or library-global extension/default mutation is enabled. Directories are streamed
in at most 16 entries per reply, not loaded whole. Each channel owns at most 64
handles; regular-file opens also consume the shared session budget, with immediate
resource refusal and idempotent release. Fixed request-order exhaustion fails closed.

Open/stat/list/lstat/read/write/rename/remove/mkdir/rmdir and the supported native
attribute operations use current-user OS semantics. Open descriptors retain their
identity across rename/path replacement for fstat/fsetstat. Append, hard links,
POSIX-rename/statvfs extensions, extended attributes, nonregular files, and timestamp
updates through an open handle return errors rather than success with ignored
semantics. Ownership/permission requests can fail according to the native OS.
Unix acquisition uses nonblocking open and confirms a regular descriptor to reject
FIFO replacement. Windows wire drive paths are converted on the target only;
drive-relative paths and device namespaces are refused. This is unrelated to the
controller's future local destination-confinement policy.

Only requested offset/bytes are written. Failure/disconnect retains a partial
file, final actual byte count and failed/interrupted outcome; nothing automatically
replays, resumes, or renames it. Read-source size/modification changes are refused.
This check is not protection against every malicious same-account source mutation.
OS disk/remote-filesystem stalls and complete filesystem auditing are not promised.

The standard OpenSSH modern SCP fixture uses a locally constructed trusted,
source-bound profile, and `-X buffer=65536`. It compiles and starts public `syt host`
with a synthetic invitation/TLS trust, then uploads/downloads actual bytes. Legacy
SCP and arbitrary third-party client protections are not asserted. Windows/macOS
native final acceptance, downloader confinement and public exec/PTY store wiring
belong to the remaining P04 slice.
