# Stopping and Uninstalling

Stop from the target TUI, or send a normal interrupt to the CLI you started yourself. New operations should be refused within 1 second, and managed child processes and endpoints should be reclaimed within 5 seconds; these are thresholds that require actual verification, not absolute promises about malicious or runaway processes.

The program does not install services, system accounts or startup items. A helper who no longer needs it can remove the platform's two lines from their own `~/.ssh/known_hosts`; the deployer deletes helper public keys that are no longer used in the admin UI. Synthetic test material saved by hand is deleted by whoever saved it. `share-your-terminal cache clean --help` provides the cleanup entry point; the cache keeps only verified release assets, active versions are protected by locks, and a per-user directory is used by default, not Program Files.

To uninstall, delete the program files you downloaded. Docker users stop the Compose project they started and then handle their own state volume as needed; that volume contains infrastructure identities, account digests and configuration, and cannot be recovered once deleted. Do not bulk-delete shared directories or other applications' caches.

Reclaiming temporary files does not mean zero residue at the system level. The operating system, the shell, third-party SSH clients, endpoint security software or content the user explicitly saved may leave records; the platform does not promise to erase these external records.
