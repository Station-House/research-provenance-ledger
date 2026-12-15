# The first record kind: `rpl-record/v1`, kind `assessment-commitment/1` (shared design, normative for the builders)

Repository: `Station-House/research-provenance-ledger` (PUBLIC repo: no private details, no names of
people, no client names in code, docs or commits). Context for why: the Stationhouse platform runs
blinded incident assessments (at most three independent assessments per incident; the third reveals
all three). At submission the platform computes a salted SHA-256 commitment to each assessment and
appends it to this log, so after the reveal anyone can check the answer was fixed before the
reveal. Use the neutral name "incident assessments" (a contract constraint).

Decided by the CTO (2026-12-14): a scoped per-writer bearer token on a new validated route
`POST /add-record` (SUBMIT_TOKEN stays unset; `/add-entry` unchanged otherwise), called by the
platform Worker through a Cloudflare service binding (same account); the entry names the public
incident slug in clear; no task UUID, no assessment id (the salted commitment is itself the unique
per-assessment handle); this kind ships before the full §9 legal review.

## Entry bytes (canonical, strict; one encoding per record)

ASCII only, every line ends with `\n` (no `\r`), no trailing bytes, at most `MAX_RECORD_LEN = 1024`
bytes. Each field line is `<name> <value>\n` with exactly one space; names and order fixed.

```
rpl-record/v1
kind assessment-commitment/1
tier platform-recorded
writer <writer>
context <context>
incident <incident>
commitment-version 1
commitment <64 lowercase hex>
```

The first five lines are the **envelope** (magic, kind, tier, writer, context), common to every
future record kind; the rest is the kind's body. Value grammars:

- `kind`: `<name>/<version>`, name `[a-z][a-z0-9-]{0,62}`, version decimal `[1-9][0-9]{0,8}`.
- `tier` (SPEC D68): one of `self-reported`, `platform-recorded`, `replicated`. Kind
  `assessment-commitment/1` requires `platform-recorded`.
- `writer`: `[a-z][a-z0-9-]{0,31}`. The production writer is `platform`.
- `context`: 1..=128 bytes; one or more `/`-separated segments, each `[a-z0-9]` or
  `[a-z0-9][a-z0-9.-]*[a-z0-9]`. Production context: `stationhouse/incident-assessments/pilot-1`.
- `incident`: `[a-z0-9][a-z0-9-]{0,99}` (the platform's catalog slug pattern, e.g. `hugging-face`).
- `commitment-version`: for kind `assessment-commitment/1`, exactly `1` (the platform's
  `COMMITMENT_VERSION = 1`, domain `stationhouse/assessment-commitment/1`).
- `commitment`: exactly 64 lowercase hex digits (`[0-9a-f]{64}`), the 32-byte SHA-256.

Uppercase hex, leading zeros in versions, extra spaces, missing/extra/reordered/duplicate lines,
`\r`, non-ASCII bytes, an empty value, a missing final newline or trailing bytes: all refused.
`parse(b) = Ok(r)` implies `encode(r) == b` (canonicity), and `parse(encode(r)) = Ok(r)` for every
valid `r`.

Example (this exact entry is a test vector; compute its leaf hash `SHA-256(0x00 ‖ entry)` in the
vector file):

```
rpl-record/v1
kind assessment-commitment/1
tier platform-recorded
writer platform
context stationhouse/incident-assessments/pilot-1
incident hugging-face
commitment-version 1
commitment 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0
```

## Prefixes and how readers classify an entry

Prefixes in use (byte prefixes of the entry): `rpl-record/` (new: records), `rpl-seal-record/`
(seal records, only `/seal` appends), `rpl-seal-nudge/` (only `/seal/nudge`). Leaf 0 is the genesis
(format byte `0x03`, or `0x02`), identified by index. None of the three prefixes is a prefix of
another (they differ at byte 4: `r` vs `s`), and none starts with `0x02`/`0x03`.

`classify(entry)` (leaf 0 is handled by the caller, by index):
- starts with `rpl-seal-record/` → `SealRecord` (log-level; record readers skip it)
- starts with `rpl-seal-nudge/` → `SealNudge` (log-level; skipped)
- starts with `rpl-record/`:
  - not starting with `rpl-record/v1\n` → `UnknownRecordVersion` (skip; forward compatibility)
  - `rpl-record/v1\n` then a well-formed `kind` line naming a kind this build doesn't know →
    `UnknownRecordKind` (skip; forward compatibility)
  - a known kind that parses → `Record(record)`
  - anything else → `MalformedRecord(err)`: only the validated `/add-record` route appends
    `rpl-record/` entries, so a malformed one is evidence against the operator (or a bug); readers
    report it as an anomaly and never crash on it
- anything else → `Other` (an opaque entry; none exist in production, since `SUBMIT_TOKEN` is unset)

The seal scan (`SealScanner`) must ignore record entries entirely: never counted, never an alarm.

## Rust API (crate `rpl-tlog`, new module `record`; bump `rpl-tlog` to 0.7.0)

Names are binding for the other builders (the verifier crate and the formal model refer to them):

```rust
pub const RECORD_PREFIX: &[u8] = b"rpl-record/";
pub const RECORD_MAGIC: &[u8] = b"rpl-record/v1\n";
pub const MAX_RECORD_LEN: usize = 1024;
pub const ASSESSMENT_COMMITMENT_KIND: &str = "assessment-commitment/1";
pub fn is_record_entry(entry: &[u8]) -> bool;            // starts with RECORD_PREFIX
pub enum Tier { SelfReported, PlatformRecorded, Replicated }   // as_str / FromStr
pub struct AssessmentCommitment { /* private fields */ }
impl AssessmentCommitment {
    pub fn new(writer: &str, context: &str, incident: &str, commitment: [u8; 32]) -> Result<Self, RecordError>;
    pub fn writer(&self) -> &str; pub fn context(&self) -> &str; pub fn incident(&self) -> &str;
    pub fn commitment_version(&self) -> u32;   // always 1 for this kind
    pub fn commitment(&self) -> [u8; 32];
    pub fn to_bytes(&self) -> Vec<u8>;
    pub fn leaf_hash(&self) -> Hash;           // SHA-256(0x00 ‖ bytes), the tlog-tiles leaf hash
}
pub enum Record { AssessmentCommitment(AssessmentCommitment) }   // #[non_exhaustive]
impl Record {
    pub fn from_bytes(entry: &[u8]) -> Result<Record, RecordError>;  // strict; refuses unknown kinds
    pub fn to_bytes(&self) -> Vec<u8>;
    pub fn kind(&self) -> &'static str;  pub fn tier(&self) -> Tier;
    pub fn writer(&self) -> &str;        pub fn context(&self) -> &str;
}
pub enum EntryClass { SealRecord, SealNudge, Record(Record), UnknownRecordVersion, UnknownRecordKind(String), MalformedRecord(RecordError), Other }
pub fn classify(entry: &[u8]) -> EntryClass;
pub fn valid_writer(s: &str) -> bool; pub fn valid_context(s: &str) -> bool; pub fn valid_incident(s: &str) -> bool;
pub fn valid_kind(s: &str) -> bool;
pub enum RecordError { /* thiserror, #[non_exhaustive] */ }
```
