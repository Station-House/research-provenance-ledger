//! What a cosigned checkpoint proves about time.
//!
//! Witnesses are hash-only (C2SP): they see a checkpoint's size and root, never its entries. What
//! they add is a timestamp on each cosignature. With fewer than `k` compromised witnesses, the
//! **latest** cosignature timestamp on a `k`-cosigned checkpoint is no earlier than an honest
//! witness's clock at cosigning, so everything in that checkpoint existed by then. A compromised
//! witness can only push the latest timestamp later, which makes [`committed_before`] fail: a
//! liveness cost, as withholding is, never a safety one.

use crate::{UnixMillis, witness::CosignedCheckpoint};

/// Whether the entries of `cp` were committed at least `margin_ms` before `deadline`, as the
/// witnesses' clocks say: `latest cosignature timestamp + margin_ms ≤ deadline`.
///
/// The beacon check is `committed_before(cp, round_time(r), margin)` for the first checkpoint
/// including the record that names round `r`: a record that names a beacon round already public
/// when it was committed fails. (SPEC §7.6 and O3 state the bound strictly, `>`; pass
/// `margin + 1` for that form.) `None` if `cp` carries no cosignatures, which proves nothing
/// about time (v1, unwitnessed).
#[must_use]
pub fn committed_before(
    cp: &CosignedCheckpoint,
    deadline: UnixMillis,
    margin_ms: u64,
) -> Option<bool> {
    cp.latest_cosign_time()
        .map(|t| t.saturating_add(margin_ms) <= deadline)
}
