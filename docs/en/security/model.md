# Security boundaries

## Local consent

The person being helped controls local consent: the prompt is always shown, YES is initially selected (user decision 2026-12-04), and only Enter counts as consent; switching to NO and pressing Enter, Esc, q, Ctrl-C, EOF or having no terminal all refuse. An explicit skip-consent launch (`--yes`) only affects that launch; it does not hide the process, install a service or silently change consent that is already running.

## The platform is the root of trust

User decision no. 7 of 2026-11-05: the platform is accepted as the root of trust for "who can connect", and security is achieved by making the platform itself robust, not by adding a separate allowlist check on the target.

- Only helper public keys registered and enabled on the platform can connect: the gateway checks once on the outer layer, and the target checks again on the inner layer against the list pushed by the platform. The `ssh -J` command shown on the target is not itself an authorization.
- The platform stores only helper **public keys**; it never generates, stores or handles any private key. The inner SSH is end-to-end encrypted between the helper and the target; the platform only forwards and does not decrypt. A platform operator cannot connect to a user's computer without a registered key; neither the admin account nor the platform infrastructure keys can substitute for a helper key.
- If the platform is compromised, an attacker can register their own key and connect to sessions launched afterwards as well as sessions already running; can issue host certificates for forged session IDs and impersonate a target; and can alter the `/win` and `/mac` one-line launch scripts. This project does not claim to be "secure even if the platform is compromised". For deployment advice see [Deployment](../guide/deployment.md): a separate small server, not shared with other services.
- The session ID is routable and is shown only locally on the target; it never enters the admin UI, the admin API or logs. Leaking it does not grant control, but it does reveal that the session is online. The admin UI uses a display ID that has no routing purpose.

## Platform hardening (user decision no. 8)

- Optional admin TOTP (RFC 6238, 30 seconds, 6 digits, one step of tolerance either way, a code for the same step is accepted only once). If the device is lost, use the local `share-your-terminal-server admin reset` to reset the password and disable TOTP.
- Adding, disabling, enabling and deleting helper keys and changing the two switches all require entering the current admin password again.
- The 50 most recent key change records contain only time, action and fingerprint, with no session, address or content; the admin home page shows the time of the most recent change.
- The platform keeps no access logs, session logs or content logs, and stores no commands, file contents or session history. Persistence is limited to the configuration (including helper public keys and switches), the admin password digest, the optional TOTP secret, the bounded change records and the platform's own infrastructure identity.

## One-way capability

The target does not open agent, X11, reverse forwarding or arbitrary local capabilities to the helper; the gateway only accepts `direct-tcpip` to port 22 of an online session ID and is not a general-purpose proxy. Host identity is checked with a non-expiring host certificate issued by the platform (principal is the session ID), which introduces no session time limit. Network recovery does not replay unknown commands or file writes, and cannot remove uncertainty about remote side effects.

## Out of scope

Local activity covers only observable SSH/SFTP/process events and cannot audit the whole filesystem. Malicious remote endpoints, terminal emulators and third-party clients still have their own attack surface; this project does not promise complete protection against malicious endpoints, nor system-level zero residue. Files written to disk on the helper's machine are handled by OpenSSH's `scp`/`sftp`.

Download manifest signing, the platform infrastructure identity and SSH session identities are independent trust layers; OS code signing is an optional additional layer. Script integrity for `irm | iex` / `curl | sh` depends on the platform's TLS and is accepted under the root-of-trust decision; a `share-your-terminal-server launch` launch file with a pinned script digest is a stricter optional method. A private test candidate cannot become public-ready; if OS signing and notarization are done, the final bytes must be verified. Report security problems through GitHub private vulnerability reporting; see [Reporting](reporting.md).
