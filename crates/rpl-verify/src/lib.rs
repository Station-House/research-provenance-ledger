//! # rpl-verify
//!
//! The Research Provenance Ledger's **relying-party verifier**. Its one check today,
//! `rpl-verify assessments`, shows that each revealed incident assessment's commitment was in a
//! sealed, mirrored log **before the reveal**, on attested time (SPEC §7.2, §7.3, §10):
//!
//! 1. recompute each assessment's commitment from what the platform reveals ([`input`]:
//!    SHA-256 of the RFC 8785 canonical JSON of its payload, [`canonical`]) and compare it with
//!    the one served;
//! 2. build the expected entry, an `assessment-commitment/1` record
//!    ([`rpl_tlog::AssessmentCommitment`]);
//! 3. run `rpl-publisher check-mirror`'s verification ([`rpl_publisher::check_mirror_scan`]: every
//!    mirrored checkpoint against the log, the scan from leaf 0, no alarm), classify every entry
//!    ([`rpl_tlog::record::classify`]) and find the expected entry's first leaf;
//! 4. take the first counted seal including it ([`rpl_tlog::SealScanner::first_seal_including`]),
//!    mirrored, and its `T_late`: the entry existed strictly before
//!    `E = T_late + 1 s + P_clock_skew`, and it was **committed before the reveal** iff
//!    `E ≤ revealed_at` (the check `rpl_tlog::time::committed_before` makes);
//! 5. check that the log holds no commitment for the incident that no revealed assessment opens,
//!    and at most three;
//! 6. report each entry's receipt time, labelled as the operator's clock (informational).
//!
//! [`verify::evaluate`] is the pure check; [`verify::verify`] reads the log and the mirror. The
//! crate's README is the input contract, the configuration, the exit codes and the JSON schema,
//! and says what this proves and what it doesn't.

pub mod canonical;
pub mod input;
pub mod text;
pub mod time;
pub mod verify;
