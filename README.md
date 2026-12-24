# OpenSMTPD PGP at-rest filter

An OpenSMTPD 0.7/0.8 filter that encrypts incoming messages for configured envelope recipients with their OpenPGP public keys. It puts the original subject, body, and attachments inside a PGP/MIME message and replaces the visible subject with `[...]`. A structurally valid, already encrypted PGP/MIME message passes through unchanged.

**Security status:** This is security-sensitive software. Review the [threat model and deployment checks](SECURITY.md) before using it with real mail. Encryption begins in the filter; it cannot remove plaintext previously written by other components or from backups, logs, swap, or snapshots.

## Behavior

| SMTP transaction | Filter result |
| --- | --- |
| Configured recipients, ordinary message | Encrypt for all configured public keys |
| Configured recipients, valid PGP/MIME message | Pass through unchanged |
| Unconfigured recipients outside protected domains | Pass through unchanged |
| Protected and unprotected recipients together | Reject; sender must split the transaction |
| Protected domain recipient without a key | Temporarily reject |
| Recipient without a domain, with a source route, or longer than 254 bytes | Reject at `RCPT TO`, for all domains |
| Missing key, malformed or ambiguous message headers, size limit, or crypto failure | Reject without emitting plaintext DATA for that protected transaction |

Recipient selection uses accepted SMTP envelope recipients, not the `To:` header. `subaddress_delimiter` can map `alice+tag@example.org` to `alice@example.org`. The filter recognizes PGP/MIME, not S/MIME or inline PGP. A valid encrypted MIME envelope may be passed through even when it is encrypted to a different key; the filter has no private key with which to test decryptability. Already encrypted messages keep their existing visible subject. Encrypted messages with any unrecognized text outside the ciphertext, including OpenPGP armor headers such as `Version:`, are encrypted again instead of passed through.

OpenSMTPD reports recipients as the client typed them, but strips source routes and completes missing domains before delivery. The filter therefore accepts only full addresses, so `RCPT TO:<postmaster>` needs a domain as well. It cannot see a recipient that another filter changes with `rewrite`; do not combine it with `rcpt-to` rewriting.

The encrypted MIME root carries RFC 9788 `hp=cipher` and Thunderbird's `protected-headers=v1` marker. A mail client must support protected headers to show the original subject after decryption. The sender, recipients, and a fixed list of routing, threading, mailing list, and spam verdict headers remain visible. All other headers, such as `X-Spam-Report` or `User-Agent`, move inside the encrypted part. `Bcc` headers are removed.

A message for several keys is encrypted with `--throw-keyids`, so recipients cannot identify each other from key IDs. The number of keys remains visible, and a mail client must support hidden recipients to decrypt such a message. GnuPG tries each available secret key; with several of them it can exit with status 2 although `DECRYPTION_OKAY` is reported.

## Build

Requires Go 1.25 and GnuPG 2.4 or a compatible version.

```sh
go test ./...
go vet ./...
go build -o opensmtpd-filter-pgp-at-rest .
```

## Releases

[GitHub Releases](https://github.com/marco-schm/opensmtpd-filter-pgp-at-rest/releases) provide `tar.gz` archives for Linux, OpenBSD, FreeBSD, and macOS on amd64 and arm64, plus a `SHA256SUMS` file. Each archive contains the executable, this README, the license, and the example configuration. GnuPG must be installed separately on the target host. These cross-compiled binaries have build coverage; test the filter with your exact OpenSMTPD version and mail route before production deployment.

After downloading an archive and `SHA256SUMS` into the same directory, verify it with `sha256sum -c SHA256SUMS` (or `shasum -a 256 -c SHA256SUMS` on macOS).

## Configure

Copy [config.example.json](config.example.json) to a root-owned file outside the repository. Replace the sample address, public key path, and fingerprint. Keep private keys **off the mail server**. The key file must contain exactly one public certificate with a usable encryption key. The filter validates the fingerprint and key state at startup and pins the public key in memory for its lifetime; restart it after changing a key.

Protect public key files and every parent directory against writes by untrusted users. Keep a tested, separate backup of each recipient's private key and revocation certificate. Lost private keys make stored encrypted mail unrecoverable.

Apply the filter to every route that can deliver to protected mailboxes, including authenticated submission and local injection. The exact OpenSMTPD syntax and routing rules depend on the installation; validate the complete configuration with `smtpd -n` before reloading it. A minimal illustration is:

```text
filter "pgp-at-rest" proc-exec "/usr/local/libexec/smtpd/opensmtpd-filter-pgp-at-rest -config /etc/opensmtpd-filter-pgp-at-rest.json"
listen on all filter "pgp-at-rest"
```

Set `protected_domains` for domains where unknown aliases must fail closed. Verify that every alias and rewritten address reaching a protected mailbox has a key mapping. `max_bytes` limits one protected message; `max_bytes` × `max_sessions` limits the message data buffered for all sessions together. Idle sessions and unprotected mail do not count. When the total is reached, further protected messages are temporarily rejected. Encryption needs additional memory for copies of one message. The filter buffers protected messages in memory and sends plaintext to GnuPG over stdin; it does not create a plaintext spool itself. For each encryption, it writes the public keys to a private directory below `TMPDIR` and removes it afterwards. The operating system may still swap process memory.

## Before production use

1. Trace queue, temporary file, log, and mailbox writes on the exact OpenSMTPD build and filter chain. Ensure no component persists message content before encryption. In particular, check antispam and MIME filters, debug logging, backups, and snapshots.
2. Test ordinary and already encrypted mail through every listener and local delivery path. Confirm that already encrypted messages are byte-for-byte unchanged.
3. Decrypt in the intended mail clients and compare subject, body, attachments, flags, and replies. Some clients display only `[...]` for the subject.
4. Test missing and rotated keys, malformed MIME, mixed recipients, size limits, concurrent sessions, filter crashes, and service restart behavior. Observe that protected delivery fails closed.
5. Check DKIM and ARC handling. Modifying a message invalidates its original signatures; perform authentication before transformation and decide how to retain evidence.

Historical Maildir migration is a separate operation and is **not** performed by this filter. Back up and verify existing mail before any migration.

## References

- [OpenSMTPD filter protocol](https://github.com/OpenSMTPD/OpenSMTPD/blob/master/usr.sbin/smtpd/smtpd-filters.7)
- [RFC 3156, MIME Security with OpenPGP](https://www.rfc-editor.org/rfc/rfc3156.html)
- [RFC 9788, Header Protection for Cryptographically Protected Email](https://www.rfc-editor.org/rfc/rfc9788.html)

## License

[MIT](LICENSE)
