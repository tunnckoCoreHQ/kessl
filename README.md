# kessl [![license](https://badgen.net/github/license/tunnckoCoreHQ/kessl)](LICENSE)

[![depot ci](https://badgen.net/github/checks/tunnckoCoreHQ/kessl/master?label=depot%20ci&icon=https://depot.dev/favicon-dark/favicon.svg)](https://github.com/tunnckoCoreHQ/kessl/commits/master)

A vault for secrets that you host yourself. A server holds your encrypted entries and answers requests. A bridge shows your computer a security key, so a browser can use the passkeys in the vault.

**Thank you, [Depot CI](https://depot.dev/products/ci), for powering our builds.**

An entry is a note, an API key, a password, a TOTP or HOTP key, a passkey, or a seed for derived keys. Each entry is one `age` file with post-quantum encryption, in a local folder or in a storage with the S3 API. The server key is sealed by the TPM of the machine, and a recovery key that you keep offline opens every entry without kessl.

kessl builds on [soft-fido2](https://github.com/pando85/soft-fido2), [age](https://github.com/str4d/rage), [object_store](https://github.com/apache/arrow-rs-object-store), and [axum](https://github.com/tokio-rs/axum).

## Run it

kessl runs on a Linux machine with a TPM and `systemd-creds`.

```sh
kessl-server init
kessl-server run
kessl-bridge
```

1. `kessl-server init` makes the vault, seals the server key, and writes the client token. It prints the recovery key, a text that starts with `AGE-SECRET-KEY-PQ-1`. Keep it offline: kessl does not show it again.
2. `kessl-server run` unlocks the server and listens on `127.0.0.1:7377`.
3. `kessl-bridge` shows the computer a security key with the name `kessl`. It needs read and write access to `/dev/uhid`.

The server keeps its own files in `$XDG_CONFIG_HOME/kessl` and the vault in `$XDG_DATA_HOME/kessl`. The flags `--dir`, `--store`, and `--listen` change them. See [docs/index.md](docs/index.md) for the rest.

## License

[AGPL 3.0](LICENSE)
