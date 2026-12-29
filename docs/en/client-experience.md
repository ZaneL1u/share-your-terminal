# Target cache, Go TUI and session metrics

2026-09-27. The design requirements have been updated; this document is not proof that the SSH service implementation is complete.

## Confirmed decisions

- The connection command (`ssh -J HOST[:PORT] SESSION-ID`) is shown only locally on the target, and the user sends it to the helper; it contains no secret. The platform admin UI/API provides no copy action, template, session ID or routing identity.
- With vulnerabilities in the SSH client and terminal themselves excluded by the user, the product forbids the target from controlling the controller by default, as a capability boundary. No reverse execution/RPC, agent/X11/remote forwarding or controller local services are opened; file downloads must be initiated by the controller.
- **Final technology choice: client and platform are implemented in Go, and the target TUI uses no Vue TUI, Node or Bun.** Since P10 the admin web UI is written in React, shadcn (Base UI) and Tailwind CSS v4, with its build embedded by `go:embed` (see [ADR-0002](../decisions/0002-admin-web-ui-react.md), Chinese); neither end users nor the platform runtime need Node or any other JavaScript runtime.
- Dark terminal, light web admin UI. Metrics update every 2 seconds and cover only the current assistance session.

## Recommended directories and the two download modes

The default recommendation is `cached`: the binary is cached, and repeated launches download only when the cache is missing or fails verification. `ephemeral` is also offered: the program for this run is also placed in a temporary directory and cleaned up on normal exit.

| OS | Suggested program cache | Session temporary data |
|---|---|---|
| macOS | `~/Library/Caches/share-your-terminal/releases/<version>/<arch>/<digest>/` | An exclusive `share-your-terminal-*` directory under the system temporary directory |
| Linux | `$XDG_CACHE_HOME/share-your-terminal/releases/`, or `~/.cache/share-your-terminal/releases/` when unset | A suitable `$XDG_RUNTIME_DIR` (permissions/capacity verified) or an exclusive directory under the system temporary directory |
| Windows | `%LOCALAPPDATA%\ShareYourTerminal\Cache\releases\<version>\<arch>\<digest>\` | An exclusive `share-your-terminal-*` directory under the system temporary directory corresponding to `%TEMP%` |

Directory paths are resolved through system APIs / Go `os.UserCacheDir` and `os.TempDir`, never by hard-coding a particular user's absolute path. On Windows the Known Folder API can handle redirection. If the program is restricted by enterprise noexec/application control, the reason is reported and an explicit directory may be specified; policy is never bypassed by elevation.

Program Files suits a formal machine-wide install, usually requires administrator approval, and is not suitable as the default directory for this tool's one-line launch under a standard user. If long-term manual installation is supported in the future, the Windows per-user Programs directory / a formal installer can be used, but that is a different distribution method. The cache directory can be deleted and downloaded again; it is not an install location that must be kept permanently.

`tmp` is not a general convention for "deleted automatically once no longer in use"; whether it is cleaned on reboot depends on the system and policy. The application cleaning up after itself is the primary mechanism; system cleanup is only a supplement. Do not advertise that a reboot always deletes every file in Windows `%TEMP%`.

## Reuse, updates and cleanup

1. Resolve the target version, OS, architecture, release identity and digest from a trusted release manifest; never run code just because the server returned an arbitrary URL.
2. A cache hit must verify the actual bytes/signature, file type and user ownership, not just the file name or `--version`.
3. Downloads are written to a `.partial` temporary file on the same volume and published atomically after verification; a download lock and a run lock coordinate concurrency so that another launcher never runs a partial file.
4. At runtime one version directory is pinned, and a running EXE is never overwritten in place. The program holds a usage lock that can be verified across processes; a PID file can only assist and cannot handle PID reuse on its own.
5. On exit the session directory is cleaned up; cache mode keeps the verified program. Cleaning old versions first takes an exclusive lock without blocking, and skips versions in use.
6. The next launch reclaims orphan directories confirmed to belong to this tool and not in use, without following symlinks/reparse points and without scanning or deleting temporary files not managed by this tool.
7. Provide `share-your-terminal cache clean` (planned interface) to delete unused versions. No boot-time cleanup service is registered. No continuous background cleanup is promised while the tool is not running.
8. The cache contains only programs, release verification material and cache management information. Private keys, authorizations, command output and file activity history must never enter the cache. Every new session generates new keys as usual.

On Windows, the launching PowerShell waits for the EXE to end and then cleans up the one-time directory; if files are still in use, this is reported and retried next time.

## TUI technology and the Vue research conclusion

`vue-termui` does exist, built on Vue 3 + OpenTUI; Bun and OpenTUI officially provide ways to package a single executable, so **using a Vue TUI does not require end users to install Node/Bun by hand**. However, the binary would need to carry the runtime/native components, and process communication and lifecycle between the Go control core and that UI would also need to be designed.

The user then chose to prioritize size and use Go only, so that approach is not adopted. For the target TUI, Go's Bubble Tea/Lip Gloss are suggested, with components chosen as needed and no unrelated dependencies such as Markdown/WebView/browser engines. Before implementation starts, dependency versions are pinned and the actual output is measured.

The size budget is measured on release builds for each target platform: uncompressed binary, download package and any bundled dynamic libraries are listed separately. `CGO_ENABLED=0`, `-trimpath` and `-ldflags='-s -w'` can be evaluated, but support from the corresponding terminal/SSH libraries must be verified first. No specific MB figure is promised up front, and executable packers that may interfere with signing and security software recognition are not used by default.

## Metric semantics

### Sampling and traffic boundary

- Units: rates in `KiB/s` / `MiB/s`, totals in `KiB` / `MiB` / `GiB`, explicitly binary units.
- Direction is relative to the target: sent = target to controller; received = controller to target. The UI also states the direction in text and does not rely only on arrows or color.
- The local counting point is at the boundary where the inner SSH session stream enters/leaves the relay transport adapter, and each byte is counted once; it includes inner SSH protocol overhead and excludes outer TLS/WebSocket/IP retransmissions. The label is "assistance channel traffic", not network-card line rate or pure file size.
- File transfer progress is counted separately by file payload; the two are expected to differ and are never added together.
- Traffic from a shell subprocess's own `curl` to external sites, system updates or a browser does not go through this assistance channel and cannot be counted in this metric; output that is later returned over SSH is counted.
- A monotonic clock is used, and rate = difference in cumulative bytes / actual elapsed time; the UI takes a snapshot every 2000 ms and does not assume the scheduling interval is always exactly 2 seconds.
- The default sampling window is the last 120 seconds / 60 points, in memory only; commands, disconnects, stops and other events in the event stream update immediately and are not blocked by the 2-second sampling rhythm.

### Latency

- "RTT to relay" is measured by application-level ping/pong on the current connection and is explicitly a link segment, not ICMP.
- "Controller ↔ target RTT" is shown only as an independent sample when both sides support end-to-end probing; standard OpenSSH has no general controller probe to rely on, so the UI shows `— / 对端未提供` ("— / not provided by peer"), and does not double the relay RTT or patch together an end-to-end latency.
- Expired/timed-out samples show unknown and the sample age, never 0 ms; low-latency/disconnected states carry text and do not rely only on green/red.

### Two-way synchronization does not open reverse control

The Go core is the source of state; the local TUI subscribes to typed events and sends allowlisted local intents (expand, filter, pause scrolling, end session). If state visible to the controller is provided, only declared status messages are sent over the authorized inner channel; no general remote RPC or local execution entry point is exposed.

The platform web pages receive redacted counter snapshots through their management channel, containing only an independent display ID, state, OS/version, channel counts and traffic counters, without RTT (see [Admin UI](deployment/admin.md)); there is no terminal text, file path, identity fingerprint or connection command. The platform's network statistics and the target's counting point may differ, and the boundary must be labeled; it must not be claimed that the two counts naturally match byte for byte.

## Interface direction and prototype boundary

- Dark terminal: btop-style compact information density, session status and a prominent stop at the top, a metrics band and 120-second trend, commands on the left and file activity on the right, coverage note and keyboard hints at the bottom.
- Light admin UI: lightweight navigation, an online list and the necessary status/network data. No "connect", "copy SSH", "terminal replay" or "file browser" entries.
- The prototypes all use clearly labeled synthetic data. The simulation updates every 2 seconds and demonstrates layout and interaction; it does not prove that real SSH traffic collection or the two-way security boundary is implemented.

## Official references

- [Go UserCacheDir](https://pkg.go.dev/os#UserCacheDir)
- [XDG Base Directory](https://specifications.freedesktop.org/basedir/latest/)
- [Windows Known Folders](https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid)
- [Windows installation context](https://learn.microsoft.com/en-us/windows/win32/msi/installation-context)
- [Apple file system directories](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemOverview/FileSystemOverview.html)
- [Vue TermUI](https://github.com/vue-terminal/vue-termui)
- [Bun standalone executables](https://bun.sh/docs/bundler/executables)
- [OpenTUI standalone executables](https://opentui.com/docs/reference/standalone-executables/)

## History scrolling addendum

The command and file panels each have their own fixed-height scroll area; titles, filters and the coverage note stay outside the scroll area. Events are ordered oldest to newest. At the bottom the view follows new entries; after scrolling away from the bottom the reading position is kept, and a floating down arrow below shows "回到最新" ("back to latest") and the number of new entries. Clicking it, or pressing End in the list, returns to the bottom and resumes following. The two panels are independent, and expanding a command does not trigger page-level scrolling.

The current browser prototype appends synthetic activity every 6 seconds, and "新增示例" ("add sample") can also be clicked; each column keeps at most 200 sample entries, and the real product's history limit is set by configuration. Pausing metrics does not pause the activity stream, and ending the simulated session stops appending.
