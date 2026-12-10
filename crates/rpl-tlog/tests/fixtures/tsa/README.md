# TEST-ONLY timestamp authorities

Four throwaway P-384 timestamp authorities (`a` to `d`; `d2` is `d`'s second signing key and
certificate, for an authority with two pins), valid 2026-01-01 to 2036-01-01. **The private keys
(`*.pk8`) are committed on purpose:** the tests sign their own RFC 3161 tokens with them
(`tests/common/tsa.rs`, which the TEST-ONLY example `examples/test_only_seal_request.rs`, the
sequencer Worker's end-to-end test and the seal publisher's tests (`crates/rpl-publisher`) also
use, and `rpl-ops dev-setup --test-only-tsa-dir` pins their issuing CAs in a local dev genesis).
None of these is, or may ever become, a real authority or CA, and every certificate's subject
says `TEST-ONLY`. Nothing outside tests, the TEST-ONLY example and local dev setup may reference
them.

| Files | What |
| --- | --- |
| `NAME.pk8` | Authority `NAME`'s signing key |
| `ca/NAME.cer` | `NAME`'s issuing CA (self-signed; its key isn't kept): the **format-3** (issuing-CA) pins, `common::tsa::authorities` |
| `NAME.cer` | `NAME`'s signing certificate, issued by `ca/NAME.cer`; `common::tsa::token` carries both |
| `legacy/NAME.cer` | `NAME`'s signing certificate from an earlier throwaway root (not kept): the **format-2** (signing-certificate) pins, `common::tsa::legacy_authorities`, and the certificate `common::tsa::legacy_token` carries (the seal-record test vector's tokens) |

Each authority has its own CA, because a format-3 genesis refuses a pin repeated across
authorities. `tsa-d` is pinned by `ca/d.cer` and `ca/d2.cer`.

Regenerate with OpenSSL 3.4 or later:

```sh
crates/rpl-tlog/tests/fixtures/tsa/gen.sh
```

It keeps the keys and `legacy/` if present (the seal-record vector `tests/vectors/seal-record-v1.txt`
signs with them; delete the keys, or pass `--legacy`, to replace them, and then regenerate that
vector). The tests hash the committed certificates, so nothing else needs updating.
