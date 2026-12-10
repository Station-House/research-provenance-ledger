//! What a cosigned checkpoint proves about time.
//!
//! Witnesses are hash-only (C2SP): they see a checkpoint's size and root, never its entries. What
//! they add is a timestamp on each cosignature. With fewer than `k` compromised witnesses, the
//! **latest** cosignature timestamp on a `k`-cosigned checkpoint is no earlier than an honest
//! witness's clock at cosigning, so everything in that checkpoint existed by then. A compromised
//! witness can only push the latest timestamp later, which makes [`committed_before`] fail: a
//! liveness cost, as withholding is, never a safety one.

// TODO(O23): add median `T_ckpt` and the beacon upper-bound window check once the even-count rule
// is finalised alongside the Lean proof for O23.

use crate::{UnixMillis, witness::CosignedCheckpoint};

/// Whether every honest cosigner's clock at cosigning was strictly more than `margin_ms` before
/// `deadline`.
///
/// A C2SP `subtree/v1` timestamp of `t` seconds means the witness's clock read in
/// `[t · 1000, t · 1000 + 999]` ms. Taking the upper end of that second, the check is
/// `latest_cosign_time + 999 + margin_ms < deadline` in checked arithmetic; overflow returns
/// `Some(false)`.
///
/// The beacon check (SPEC §7.6, O3) is `committed_before(cp, round_time(r), margin_ms)` for the
/// first checkpoint including the record that names round `r`, where `margin_ms` is `P_clock_skew`
/// (or `Δ_R`). Returns `None` if `cp` carries no counted cosignatures, which proves nothing about
/// time (unwitnessed; Ed25519 `cosignature/v1` lines never count, D51).
#[must_use]
pub fn committed_before(
    cp: &CosignedCheckpoint,
    deadline: UnixMillis,
    margin_ms: u64,
) -> Option<bool> {
    cp.latest_cosign_time().map(|t| {
        t.checked_add(999)
            .and_then(|upper| upper.checked_add(margin_ms))
            .is_some_and(|bound| bound < deadline)
    })
}
