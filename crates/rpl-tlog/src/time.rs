//! What an attested seal proves about time (SPEC §7.2, O3, O23, D47, D54).
//!
//! A seal's **attestations** are its witnesses' cosignature timestamps ([`CosignedCheckpoint`])
//! or, in the timestamp-authority phase, the `genTime`s of the RFC 3161 tokens of its counted
//! seal record, one per authority ([`crate::seal::SealAttestedCheckpoint`], D57). Both are whole
//! seconds, held as Unix milliseconds. Every function here takes any implementor of the sealed
//! trait [`AttestedTimes`].
//!
//! - **`T_late`** ([`latest_time`]) is the latest attestation time. With fewer than `k` faulty
//!   attesters at least one attestation is honest, so everything in the seal existed strictly
//!   before `T_late + 1 s` on that honest attester's clock. A faulty attester can only push
//!   `T_late` later, which makes [`committed_before`] fail: a liveness cost, never a safety one.
//! - **`T_ckpt`** ([`checkpoint_time`]) is the median: the **lower middle** element
//!   `t_{⌊(m−1)/2⌋}` of the sorted times `t_0 ≤ … ≤ t_{m−1}` (SPEC §7.2). With `f` faulty
//!   attesters and `2f < k ≤ m`, it lies between the smallest and largest honest time: O23,
//!   proved in Lean (`lean/ProvenanceLedger/Time.lean`: `O23_ckpt`, with `O23_late` for
//!   `T_late`, and `tCkpt_eq_lowerMedian`, which shows the proof's `T_ckpt` is this lower median).
//!   [`lower_median`] says why, and the tests check it exhaustively for small `m`. O9a judges overdue receipts on it
//!   ([`crate::receipt_status`], D54).
//!
//! Every function returns `None` for a checkpoint with no attestations (for example one opened
//! with `k = 0`): it proves nothing about time.

use crate::{
    UnixMillis, checkpoint::Checkpoint, composite::LogBinding, witness::CosignedCheckpoint,
};

mod sealed {
    /// The seal: only this crate can implement [`super::AttestedTimes`].
    pub trait Sealed {}
    impl Sealed for crate::witness::CosignedCheckpoint {}
    impl Sealed for crate::seal::SealAttestedCheckpoint {}
}

/// A verified checkpoint with time attestations: a witnessed [`CosignedCheckpoint`], or a seal
/// counted by the log-order scan of seal records ([`crate::seal::SealAttestedCheckpoint`], D57;
/// a merely valid record, [`crate::seal::VerifiedSealRecord`], has no times). Sealed: only
/// this crate's verified types
/// implement it, so no caller can pass arbitrary times to [`checkpoint_time`],
/// [`committed_before`] or [`crate::receipt_status`].
pub trait AttestedTimes: sealed::Sealed {
    /// The counted attestation times in Unix milliseconds (whole seconds), one per attester,
    /// sorted ascending.
    fn attestation_times_ms(&self) -> Vec<UnixMillis>;

    /// The attested checkpoint.
    fn attested_checkpoint(&self) -> &Checkpoint;

    /// The binding it was opened under.
    fn attested_binding(&self) -> &LogBinding;
}

impl AttestedTimes for CosignedCheckpoint {
    fn attestation_times_ms(&self) -> Vec<UnixMillis> {
        let mut t: Vec<UnixMillis> = self.cosign_times().values().copied().collect();
        t.sort_unstable();
        t
    }

    fn attested_checkpoint(&self) -> &Checkpoint {
        self.checkpoint()
    }

    fn attested_binding(&self) -> &LogBinding {
        self.binding()
    }
}

/// The lower-middle median `t_{⌊(m−1)/2⌋}` of `times` (in any order), or `None` if empty.
///
/// Why it lies between honest times when `2f < k ≤ m` (`f` faulty values among `m`): `2f < m`, so
/// `f ≤ ⌊(m−1)/2⌋`. At least `m − ⌊(m−1)/2⌋ > f` values are at or above the lower middle, so one
/// of them is honest: it is at most the largest honest value. At least `⌊(m−1)/2⌋ + 1 > f` values
/// are at or below it, so one of them is honest: it is at least the smallest honest value.
#[must_use]
pub fn lower_median(times: &[UnixMillis]) -> Option<UnixMillis> {
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    let m = sorted.len();
    if m == 0 {
        return None;
    }
    Some(sorted[(m - 1) / 2])
}

/// `T_ckpt`: the lower-middle median of `cp`'s attestation times, or `None` with none.
#[must_use]
pub fn checkpoint_time(cp: &(impl AttestedTimes + ?Sized)) -> Option<UnixMillis> {
    lower_median(&cp.attestation_times_ms())
}

/// `T_late`: the latest of `cp`'s attestation times, or `None` with none.
#[must_use]
pub fn latest_time(cp: &(impl AttestedTimes + ?Sized)) -> Option<UnixMillis> {
    // The maximum, not the last element: no reliance on an implementor's sort order.
    cp.attestation_times_ms().into_iter().max()
}

/// Whether every honest attester's clock at attesting was strictly more than `margin_ms` before
/// `deadline`.
///
/// An attestation time of `t` seconds means the attester's clock read in
/// `[t · 1000, t · 1000 + 999]` ms. Taking the upper end of that second, the check is
/// `T_late + 999 + margin_ms < deadline` in checked arithmetic; overflow returns `Some(false)`.
///
/// The beacon check (SPEC §7.6, O3) is `committed_before(seal, round_time(r), margin_ms)` for the
/// first seal including the record that names round `r`, where `margin_ms` is `P_clock_skew`
/// (or `Δ_R`). Returns `None` if `cp` carries no counted attestations, which proves nothing about
/// time (unattested; Ed25519 `cosignature/v1` lines never count, D51).
///
/// Since v0.4.0 this takes any [`AttestedTimes`]; for a [`CosignedCheckpoint`] it is exactly the
/// v0.3 check.
#[must_use]
pub fn committed_before(
    cp: &(impl AttestedTimes + ?Sized),
    deadline: UnixMillis,
    margin_ms: u64,
) -> Option<bool> {
    latest_time(cp).map(|t| {
        t.checked_add(999)
            .and_then(|upper| upper.checked_add(margin_ms))
            .is_some_and(|bound| bound < deadline)
    })
}
