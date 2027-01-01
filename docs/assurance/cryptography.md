# Cryptographic inventory

Baseline for [the rehearsal](verify-release.md). Reconcile library versions with the approved [Cargo.lock](../../Cargo.lock) and delivery inventories at each upgrade. No end-to-end post-quantum readiness has been demonstrated.

| Purpose | Algorithm and implementation | Key custody and change owner | Post-quantum status |
| --- | --- | --- | --- |
| Short-lived sign-in cookies and messages | AES-256-GCM, HKDF-SHA256, ring 0.17.14 | Operator rotates the [session secret](../admin/admin-sops.md#4-rotate-the-session-secret). Keyring derives working keys in memory. | Symmetric, no migration assessment |
| Session IDs, generated values and form tokens | OS randomness via SystemRandom, HMAC-SHA256 for forms, ring 0.17.14 | Keyring generates session material in memory at sign-in. Users control the lifetime of generated vault values. | No migration assessment |
| Audit references and write coordination | HKDF-SHA256 and HMAC-SHA256 for references, SHA-256 for claim names, ring 0.17.14 | Operator rotates the session secret used for audit key derivation. Claim names have no key. | No migration assessment |
| Entra identity and sign-in challenge | RS256 verification and PKCE S256, ring 0.17.14 | Microsoft rotates signing keys. Keyring holds public keys and makes a verifier for each sign-in. | Classical RSA |
| HTTPS | TLS via reqwest 0.13.5, rustls 0.23.49 and ring 0.17.14. Negotiated suites depend on the peer. | Operator controls ingress certificates. Service providers control remote certificates. | Check both endpoints at installation |
| Vault keys and certificates | Algorithms depend on vault policy. x509-cert 0.3.2 parses X.509. Keyring reads PKCS #12 structure without decrypting it. | Vault administrators and issuers set policy, rotation and exportability. Review any exported copies separately. | Requires provider and client assessment |
| Release evidence | SHA-256 file digests and GitHub build provenance. Rehearsal used a P-256 signing certificate and GitHub CLI 2.105.0 for offline checks. | Workflow obtains a short-lived signing identity. The agency refreshes trusted roots separately. | Classical signature |
