# Local Consent

Every new target process must obtain a fresh local consent before registering. Without an explicit `--yes`, the prompt reads the real `/dev/tty` or the Windows console; each input, output and restore handle is opened independently and its terminal type verified, and the standard streams may be redirected.

## The selection screen

When the terminal supports VT control sequences and color and is large enough (at least 48 columns × 18 rows, and the most compact layout fits), the prompt is a consent card with a mascot. The sample below is the English interface, rendered from the production strings at 100 columns:

```text
  Share Your Terminal

   ▄▄▀▀▀▀▀▀▀▀▀▀▄▄
 ▄▀███▀▀▀▀▀▀▀▀█▀█▀▄         Domo:
 ██▀▀██▀▀██████▀▀██▄▀▀▀▀▄   Hi alice, someone wants to control
 █▀▀████▀▀██████▀▀███▀▀██   this computer remotely to help you.
 ██▀▀█▀▀▀▀▀▀▀▀█▀▀██▀▀▀▀▀    Read the points below, then decide
 ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀███       whether to let them in.
   ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
    █▀▀█      █▀▀█

 ╭─ ▲ Remote assistance request ──────────────────────────────────╮
 │                                                                │
 │   This session only authorizes Example Assist                  │
 │   (assist.example.com) to assist remotely                      │
 │                                                                │
 │   ✓ They can run programs and view or change files as alice    │
 │   ✗ They do not get administrator rights                       │
 │   ✓ This permission covers this session only and ends with it  │
 │   ✓ Keep this window open while they help; close it or press   │
 │     Ctrl-C to disconnect                                       │
 │                                                                │
 │   Allow remote assistance?              Allow         Deny     │
 │                                                                │
 ╰─────────────────────────────────── ←/→ choose · Enter confirm ─╯
      Open source, auditable · https://github.com/ZaneL1u/share-your-terminal · Stars welcome
```

The mascot Domo is a pixel turtle carrying a terminal, drawn with half-block characters (`▀▄█`) and color. It steps in place and blinks, the `>_` cursor on its shell flashes, and its lines are typed out character by character; when "Deny" is selected it pulls into its shell and its lines change to an explanation of what refusing means. The whole block is at most 66 columns wide and is centered horizontally in the terminal. As the terminal gets narrower, the turtle and then its lines are dropped, and the card text wraps automatically. A redraw rewrites only the rows that changed and wraps each frame in synchronized output (DEC 2026), which terminals that do not support it ignore. When the terminal declares 24-bit color (`COLORTERM=truecolor`/`24bit`, Windows Terminal, iTerm2, WezTerm, Ghostty, VS Code, Warp and others) true color is used; otherwise colors are converted to 256 colors.

The line below the card says that this program is the open-source, auditable share-your-terminal, and gives the source link and invites a Star; it is centered on the full terminal width, shortens step by step down to just the link when it does not fit, and is the first thing dropped when the terminal is too short. The consent screen does not capture the mouse, so in most terminals the link can be clicked directly while holding Cmd/Ctrl. The plain-text prompt likewise adds a line with this link after the sentence saying the permission applies only to this session.

After a choice is made, the card collapses into one line that stays in the scrollback, for example `Share Your Terminal  ✓ Remote assistance allowed · this session only` or `Share Your Terminal  ✗ Refused · nobody can connect to this computer` (the Chinese interface shows `Share Your Terminal  ✓ 已允许远程协助 · 仅本次会话有效` or `Share Your Terminal  ✗ 已拒绝 · 没有人能连进这台电脑`). The account name in the card is the current account's short name with control, format and non-printable characters removed, at most 32 characters; when it cannot be obtained, the card says "your account" (Chinese: “你当前账号”).

The plain-text prompt is used in these cases: the output does not support VT, `TERM=dumb`, [`NO_COLOR`](https://no-color.org) is set, the terminal size cannot be obtained, or the terminal is smaller than the threshold above. The English plain-text prompt (with the same example authorization sentence) is:

```text
[Security notice]
You are allowing someone else to control this computer remotely. This session only authorizes Example Assist (assist.example.com) to assist remotely.
Once you agree, they can operate this computer as your current account, including running programs and viewing or changing files; this command does not obtain administrator rights.
Keep this window open while they help. When finished, close the window or press Ctrl-C to disconnect.
This permission applies only to this session and is revoked as soon as it ends.
Open source and auditable: https://github.com/ZaneL1u/share-your-terminal (find it useful? give it a star)

Allow remote assistance? (Left/Right to choose, Enter to confirm)
  [ YES ]    NO
```

The two screens differ only in how they are drawn; the keys, the default selection and the refusal conditions are exactly the same. On 2026-12-04 the user asked for the wording to be reduced to the "security notice" above and for **YES to be selected by default** (replacing the default No of item 5 of the 2026-11-05 decisions); on 2026-12-06 the user chose the stacked card with the mascot. The Chinese interface is the same content in Chinese: the plain text starts with `【安全提示】` and its options are `是 YES` / `否 NO`, and the card's options are `允许` / `拒绝`. When a font or terminal setting displays "ambiguous width" characters such as `▀▄█` as double width, the turtle is distorted; in such terminals, set `NO_COLOR=1` to use the plain-text prompt instead.

The "authorization sentence" after the first line is configured by the platform administrator separately for Chinese and English in the admin UI under “平台设置 → 授权说明” (Launch and platform settings → Authorization sentence in the consent prompt; the admin UI is in Chinese) (`launch.notice_zh` / `launch.notice_en`: one sentence, at most 200 characters, no line breaks). When left empty, the default is shown: "This session only authorizes `<platform domain>` to assist remotely" (Chinese: “本次仅授权 平台域名 进行远程协助”); when even the platform domain is unknown (for example when `share-your-terminal` is run without a launcher), the card shows "Someone is asking to control this computer remotely" instead. The one-line launch script passes it to share-your-terminal as base64url in `--notice-zh` / `--notice-en`; share-your-terminal decodes and validates it again and refuses to start if the format is wrong. All other text is fixed local wording that the platform cannot change.

| Key | Result |
|---|---|
| ←, →, h, l, Tab | Toggle between YES/NO |
| Enter | Submit the current choice; YES if never toggled |
| Esc, q, Ctrl-C, Ctrl-D (EOF) | Refuse |

YES is selected initially (user decision 2026-12-04), and no text needs to be typed. Pasted content (bracketed paste), unknown keys and non-ASCII bytes are all ignored and never select or confirm; a single input over 4096 bytes refuses. Failing to enter raw mode also refuses; terminal state is restored on every path, and input is not saved.

When there is no interactive terminal, it refuses immediately: stderr first prints a hint line (for example `share-your-terminal: no interactive terminal for consent, so access was refused; to consent at launch, rerun with --yes`, or the corresponding Chinese in a Chinese environment), then `share-your-terminal: CONSENT_REQUIRED: local authorization was not granted`, with exit code 3.

Windows uses bounded waits and low-level console input records, ignoring non-character events such as key-up, focus and mouse, so that these events cannot trigger a cooked read that waits for characters indefinitely. Each wait lasts at most 100 milliseconds and checks for cancellation; this process is the only console input reader during the prompt and does not leave behind reader threads or goroutines. For the system interface, see [Low-level console input functions](https://learn.microsoft.com/en-us/windows/console/low-level-console-input-functions). Windows behavior still needs native Windows VM validation; the interface design and cross-compilation are not acceptance evidence in themselves.

The Windows `CONOUT$` output handle is opened with read/write access because the system `GetConsoleMode` requires read access; based on that, Go chooses its existing Unicode console output path, so Chinese and other Unicode text does not depend on changing the system code page. The selector decodes only bounded ASCII keys, and non-ASCII input is ignored. See [GetConsoleMode](https://learn.microsoft.com/en-us/windows/console/getconsolemode).

The added Windows regression uses a console owned by a separate child process and checks real handle modes, Unicode screen characters, input bounds, cancellation, terminal state restoration and the handle count after repeated operations. The P05 one-line native test enforces the `local-console-contract` sub-case, covering the real LocalInput/WriteLocal; cross-compilation only proves the tests build. The handle-access comparison diagnostic is not a complete product acceptance; actual Windows VM PS5.1/pinned PS7 and local macOS final-source evidence still await a complete run; admin automation does not prove ordinary-user or manual desktop acceptance.

English and Simplified Chinese are supported in the first batch. Use `host --lang en` or `host --lang zh-CN` to choose the language. Verification and parsing in the download script run under the C locale; when the product child process starts, the caller's LC_ALL is restored, including the distinction between unset and empty, and LC_MESSAGES and LANG are kept. Automatic selection (since 2026-12-04): if **either** the local environment variables (the first value among LC_ALL, LC_MESSAGES and LANG that names a language; `C`/`POSIX`/`C.UTF-8` do not count) or the system UI language (on macOS the first entry of AppleLanguages, falling back to AppleLocale; on Windows the user UI display language, falling back to the user region) **is Chinese**, Chinese is shown; otherwise English. Any `zh` tag (including Traditional zh-TW and zh-HK) uses the Simplified Chinese wording. This way, Chinese users can read the security warning even if their terminal exports an English or language-less locale. Language input cannot enable skip-consent.

`--yes` and `--yes=true` skip the prompt only for this explicit launch. `--yes=false` still requires a local Yes, otherwise it refuses. `launch.consent=skip` on disk, environment variables and relay replies can neither issue nor modify the in-process grant. Operations staff can describe a future explicit skip-consent launch command, but cannot switch a process that is already running.

An accepted authorization exists only in memory and is revoked when the target stops. Network recovery keeps the same process's authorization and identity keys; a new launch generates new keys. There is no business time limit, idle expiry or periodic reauthorization; commands and writes with unknown results cannot be replayed automatically.

The helper can run programs and read and write files that the current account can access, which may include credentials. This tool does not elevate privileges and does not promise protection against a malicious remote endpoint. The connection command is displayed only locally on the target, and the user sends it to the helper themselves; the management platform does not receive session private keys, grants, commands, content or history.


## Separate terminal and redirected launches

> The diagnostic and regression records below in this section come from P05, when the prompt was a text confirmation where you typed `y`/`yes`. After P09 switched to the arrow-key selector, the key semantics are covered one by one by the pseudo-terminal cases in `internal/consent`; when refusing without a terminal, stderr has one extra `--yes` hint line. Arrow-key input on the Windows console passed in the Windows VM native (real-device) acceptance of the final candidate `0.1.0-private.8`: the P08 native case injected arrow-key sequences into PowerShell 5.1 and 7 through ConPTY, and a single Right arrow plus Enter produced consent, showing that one keypress toggles only once; see the P09 final candidate acceptance record. Manual keyboard, ordinary accounts and the desktop console have not been accepted yet.

The source of consent is a `/dev/tty`, or `CONIN$` and `CONOUT$`, that the current process can open and verify independently. When a real terminal exists, the one-line launcher, even with stdin, stdout and stderr connected to pipes (for example `curl ... | sh`, `irm ... | iex`), still shows the selection on that terminal (YES initially selected) and reads the local Enter confirmation. The output and restore handles are likewise verified first, before changing modes or writing local information. A restore failure makes the read return refusal; owned handles are closed after restoration, and the original standard streams stay independent and are neither replaced nor closed.

Writing `yes` or arrow-key sequences through a stdin pipe does not constitute local consent. When an independent terminal is genuinely missing, launch is refused; the program does not create a console, elevate privileges, set up persistence or change the authorization of an active session. Hidden invitation input and local secret output go only through the verified terminal, never into redirected stdout/stderr or the platform management API.

The current macOS diagnostic has actually run 13 regressions across the three redirected standard streams and an independent PTY, including the default No in both languages, explicit No/Yes, EOF, Ctrl-C, Escape, the input limit, wait cancellation, hidden input and local Unicode output. The child process measures complete terminal state restoration and independent descriptor cleanup, and verifies the original pipe bytes and the exact stdout/stderr/exit results. This diagnostic is not the same as complete native acceptance of the final frozen source. The Windows independent console unit and the complete signed launch behavior on real PS5.1 and pinned PS7 are run independently by the same protected runner; ordinary-user Windows, manual desktop, other architectures and real validation over 24 hours remain explicit gaps.


The truly terminal-less bilingual regression runs in an isolated child process, and the parent process does not detach its own terminal. The Unix child creates a new session and verifies that `/dev/tty` cannot be opened; Windows uses `CREATE_NO_WINDOW`, and if a console is still attached, the child calls `FreeConsole` only when the member list contains exactly its own PID, then verifies that `CONIN$` and `CONOUT$` have no valid mode. Both languages require immediate refusal with no valid grant, requests after cancellation continue to refuse, and the forged `yes` in the pipe remains readable byte for byte after the request; the parent waits with a bound and checks the fixed stdout, empty stderr and exit 3. A timeout cannot count as passing evidence for the no-terminal case.

The earlier complete Windows run timed out when the existing `TestP05Consent` called the consent prompt directly, because that test process, although its standard streams were redirected, still owned an independent console. That failure does not prove the product should refuse a real console, nor does it allow skipping the refusal checks. The new isolated fixture keeps the original language, default-refusal and explicit-consent tests; the complete local and Windows VM evidence for the final frozen source is graded in the P05 acceptance record.


Terminal handle cleanup is verified through actual resource identity. The Windows unit tests capture every real input, output and restore handle before closing, and after returning require the kernel to report that original handle as invalid, while checking that the original standard streams are still valid, modes are restored and a restore failure refuses. The native one-line test verifies that processes, pipes and bridge resources have been joined and cleaned up, and the complete result consumer additionally requires an independent handle-close receipt from the same source. The handle count of the whole process includes Go runtime resources, and independent non-product waits were measured to change that count as well, so equality of the whole-process count or a fixed tolerance is not used in place of verifying owned resources.


The Windows launcher first queries whether the caller actually owns a console; connecting the standard streams to pipes does not change the source of local consent. When the caller truly has no console, the new target process stays console-less while preserving the original standard streams exactly; a bare `host` refuses by default and returns the fixed CONSENT_REQUIRED, empty stdout and exit 3, while `version` returns the version text normally with empty stderr and exit zero. With an existing foreground console and ConPTY, the local prompt, explicit No/Yes and hidden invitation still use the independent terminal. The four signed focused launch checks on both current PowerShell versions have passed; complete candidate behavior is defined by the native acceptance record for the same source and the strict result report, and partial checks do not replace complete acceptance.
