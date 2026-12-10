# TEST-ONLY timestamp authorities

Four throwaway P-384 timestamp authorities (`a` to `d`; `d2` is `d`'s second certificate, for an
authority with two pins), issued by a throwaway test CA, valid 2026-01-01 to 2036-01-01. **The
private keys (`*.pk8`) are committed on purpose:** the tests sign their own RFC 3161 tokens with
them (`tests/common/tsa.rs`). None of these is, or may ever become, a real authority, and every
certificate's subject says `TEST-ONLY`.

Regenerate with OpenSSL 3.4 or later:

```sh
crates/rpl-tlog/tests/fixtures/tsa/gen.sh
```

The tests hash the committed certificates, so nothing else needs updating.
