# Confirmation: rpl-sig after the fix round

`review/REVIEW.md` is your review. The branch now has the fix round (commits c639e83, 9f2a87f, 9939570, 1bea1b5); the implementer's notes are in `crates/rpl-sig/README.md`. Also added, at the consensus engine's request:
- zeroization on drop;
- a constant-time `PK.root` compare in `from_bytes` (`subtle`);
- documented custody re-derivation through `public_key()`;
- reuse of `SigningKey`'s expanded keys (with the cost documented);
- a native-only `aws-lc-rs` ML-DSA-87 differential test.

Rulings: code 1 for both logs; RustCrypto is the only shipped backend.

For M1–M5 and m1–m7, confirm whether each is resolved, with file and line. m3 was declined: give your view. Check the new code for regressions:
- the fault check (`FaultDetected`);
- the boxed expanded key;
- the additive features (does every feature combination compile? Is `--no-default-features` sane?);
- the constant-time compare;
- the aws-lc test's gating, which must keep it out of wasm and out of the shipped dependencies.

Commands (offline):
`export PATH=/opt/homebrew/opt/rustup/bin:$PATH CARGO_HOME=$PWD/.cargo-home; cargo test --offline -p rpl-sig; cargo clippy --offline -p rpl-sig --all-targets --all-features -- -D warnings; cargo build --offline -p rpl-sig --target wasm32-unknown-unknown`.

If aws-lc-rs can't build in your sandbox, say so and review that test statically.

Write `review/CONFIRM.md` (resolved, not resolved, new; a verdict). Commit only that file.
