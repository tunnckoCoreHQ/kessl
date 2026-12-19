# kessl [![license](https://badgen.net/github/license/tunnckoCoreHQ/kessl)](LICENSE)

[![depot ci](https://badgen.net/github/checks/tunnckoCoreHQ/kessl/master?label=depot%20ci&icon=https://depot.dev/favicon-dark/favicon.svg)](https://github.com/tunnckoCoreHQ/kessl/commits/master)

A vault for secrets that you host yourself. A server holds your encrypted entries and answers requests. A bridge shows your computer a security key, so a browser can use the passkeys in the vault.

**Thank you, [Depot CI](https://depot.dev/products/ci), for powering our builds.**

An entry is a note, an API key, a password, a TOTP or HOTP key, a passkey, or a seed for derived keys. Each entry is one `age` file with post-quantum encryption, in a local folder or in a storage with the S3 API. The server key is sealed by the TPM of the machine, and a recovery key that you keep offline opens every entry without kessl.

kessl builds on [soft-fido2](https://github.com/pando85/soft-fido2), [age](https://github.com/str4d/rage), [object_store](https://github.com/apache/arrow-rs-object-store), and [axum](https://github.com/tokio-rs/axum).

## License

[AGPL 3.0](LICENSE)
