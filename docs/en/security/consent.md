# P01 local consent and lifecycle boundaries

## Current behavior (P09)

The rest of this page is the authorization boundary established in P01 and still applies; the "Current CLI" section in it is the historical state at the time of P01. Current behavior:

- Local confirmation is an arrow-key selector with YES initially selected (user decision 2026-12-04); Enter commits the current choice. Esc, q, Ctrl-C, Ctrl-D/EOF and having no terminal all refuse; with no terminal, stderr suggests relaunching with `--yes`, and the result is `CONSENT_REQUIRED`/3. See [Local authorization](../usage/consent.md).
- `--yes` only skips the prompt for this launch; it does not hide the process, create persistence or change a session that is already running.
- Consent only decides whether this computer is open; who can connect is decided by the helper public keys registered on the platform. The platform is the root of trust (user decision no. 7); for the consequences of a compromised platform see [Security boundaries](model.md). The inner SSH is end-to-end encrypted, the platform holds no private keys, and it keeps no access logs.

## P01 authorization boundary

`internal/consent.Request(ctx, launchYes, prompt)` creates an authorization only when the current process has an explicit `--yes`, or when the local input adapter returns `Yes` with no error. The default `No`, a nil prompt, EOF, an unknown decision and an already cancelled context all refuse; cancellation is checked again after the callback returns. The Prompt must respond to context cancellation and is responsible for local terminal detection and closing input; it cannot be supplied by a network message or by admin settings.

A `Grant` has only a hidden state pointer, which internally holds a random nonce, the explicit decision and a cancellation context. The public zero value cannot authorize, and a copied Grant shares revocation; there is no validity period, idle expiry or periodic reauthorization. JSON, text and gob encoding and decoding explicitly return errors, so it cannot be restored from disk. This object is an in-process capability boundary; it is not an isolation mechanism against malicious Go code in the same process or processes of the same account, and it does not promise physical erasure of all copies in memory.

`lifecycle.Admit(parent, grant)` is the current real admission boundary. `Session.Go` checks for an active authorization on every admission; `Stop` permanently marks the session stopped, revokes the authorization, and cancels and joins registered work, and repeated or concurrent calls wait for completion in the same way. Grant revocation propagates context cancellation, and no new work is admitted after cancellation. An admission concurrent with revocation may succeed before the linearized check, and admitted workers must honor the context and stop. Do not call the same Session.Stop from inside one of its own workers, or it will wait for itself. Network recovery cannot change the stopped state or replace an existing authorization.

P02 route registration and recovery and P03 executor construction must consume an active `Session`, calling `Check` at admission or registering cancellation-managed work through `Go`; they cannot pass just a bool and cannot bypass it to the generic `Owner`. The specific protocols still need their own atomic commit/cancel handling; P01 does not claim to already block SSH services or route registrations that do not exist yet. The concurrency limit for Go callbacks is the responsibility of the consumers of their resource budgets; this boundary does not create an unbounded queue of its own.

## Current CLI

`share-your-terminal host` and `share-your-terminal host --yes=false` return exit code 3 and a fixed `CONSENT_REQUIRED`. `share-your-terminal host --yes` or `--yes=true` goes through the production consent/admission boundary, then returns exit code 1 and `UNSUPPORTED`, revoking and closing the prepared objects without opening the network, an executor or a persistent resident process. `--yes` belongs only to host and is not loaded from the environment or persistent configuration. The Ctrl+C process context is passed into the preparation path.

P01 has no interactive prompt yet, so the normal entry point always refuses. The complete zh-CN/en wording, real console input, the default No choice and the TUI/stop UX belong to P05/P06. The P01 Prompt interface is driven by tests that simulate the local choice; this automated test is not real desktop console acceptance.

## Evidence

`TestP01ConsentRequired` verifies, through the production API, refusal for the zero value, default No, EOF, explicit local/launch Yes, revocation, cancellation and serialization. Package-level race tests separately test late callbacks, shared revocation, concurrent Stop join, and admission/revocation races. The strict four-item contract check is `go run ./tools/checktests -phase P01`.

See P01 engineering evidence. Real native interaction, process-tree cleanup, P02/P03 integration and stability beyond 24 hours have still not been verified by this task.
