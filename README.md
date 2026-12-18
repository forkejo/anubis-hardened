# Anubis Hardened

[Anubis Unbranded](https://github.com/VityaSchel/anubis-unbranded) with privacy and proof-of-work hardening. Anubis Unbranded is [Anubis](https://github.com/TecharoHQ/anubis) with a customization overlay folder.

## Changes

- Request logs leave out client IP addresses.
- Challenges store neither the client's IP address nor its user agent, and drop a Referer of 1,000 or more characters.
- The auth cookie is bound to a keyed HMAC of the client's IP address instead of its plain SHA-256. The missing-cookie retry uses a keyed hash too.
- Anubis reads at most 64 KiB of request headers.
- Proof-of-work difficulty can be set in bits, and a pass with at least as many zero bits as asked is accepted.
- The web bundles are built without source maps.
- The challenge page labels its progress bar with the page heading, and suggests allowing JIT when the check is slow.

## Updates

At each Anubis release, these changes are rebased onto Anubis Unbranded's `main`. Upstream's [documentation](https://anubis.techaro.lol/docs/) applies to everything else.

## License

MIT, like Anubis. See [LICENSE](LICENSE).
