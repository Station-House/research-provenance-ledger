import ProvenanceLedger.Records

/-!
# The record encoding, byte by byte (SPEC §20 O29)

The `rpl-record/v1` envelope and the body of kind `assessment-commitment/1`, over bytes
(`List UInt8`, the Rust parser's `&[u8]`: so non-ASCII bytes, `\r` and the genesis format bytes
`0x02`/`0x03` are ordinary inputs, not excluded by the type). Its grammar is
`crates/rpl-tlog`'s `record` module (SPEC §9):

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

ASCII, every line ending in `\n`, each field line `<name> <value>` with exactly one space, names
and order fixed, no trailing bytes, at most `MAX_RECORD_LEN = 1024` bytes. Value grammars:
`writer` `[a-z][a-z0-9-]{0,31}`; `context` 1 to 128 bytes of `/`-separated segments, each
`[a-z0-9]` or `[a-z0-9][a-z0-9.-]*[a-z0-9]`; `incident` `[a-z0-9][a-z0-9-]{0,99}`; a kind
`<name>/<version>`, name `[a-z][a-z0-9-]{0,62}`, version `[1-9][0-9]{0,8}`; `commitment` exactly
64 lowercase hex digits, the 32-byte SHA-256.

## What is proved

- **Canonicity** (`parse_canonical`): `parse b = some r → encode r = b`, so there is one encoding
  per record; **round trip** (`parse_encode`): `valid r → parse (encode r) = some r`; `parse`
  yields only valid records (`parse_valid`); and a valid record's encoding is no other record's,
  valid or not (`encode_injective`, from the encoding's eight `\n` bytes: `nlCount_encode`).
- **The prefixes**: `rpl-record/`, `rpl-seal-record/` and `rpl-seal-nudge/` are pairwise
  non-prefixes of one another (`prefixes_not_prefix`), so no entry starts with two of them
  (`startsWith_disjoint`), and none starts with `0x02` or `0x03`. Every encoded record starts with
  `rpl-record/v1\n` and with neither seal prefix, and its first byte is `r` (`0x72`), neither
  genesis format byte (`encode_prefixes`).
- **Classification** (`classify`, the Rust `classify`, leaf 0 handled by the caller): a function
  into disjoint classes (`EntryClass`). An `rpl-record/` entry whose first line is
  `rpl-record/v<N>` with `N` a canonical version (`[1-9][0-9]{0,8}`) other than 1 is a record of
  an unknown version; any other first line is a malformed record (`magicOf`); in v1, a malformed
  kind line is malformed, a well-formed one naming an unknown kind is an unknown kind, and the
  known kind must parse (`recordClass`). Then with `classify b = .record r ↔ parse b = some r`
  (`classify_record_iff`), so an encoded valid record classifies as itself (`classify_encode`) and
  never as a log-level entry; `sealRecord` and `sealNudge` exactly for their prefixes
  (`classify_sealRecord_iff`, `classify_sealNudge_iff`); an entry starting with a genesis format
  byte is `other` (`classify_genesisFmt`).
- **The bridge to `records.qnt`'s abstraction.** `abstractOf b` is the entry's abstraction
  (`Records.Entry`): its head (`headOf b`), whether its kind line is well-formed and its kind
  known (`kindAbs b`), the writer and the context of the record it parses as (as `String`s,
  `asciiString`; `""` if it doesn't parse), and whether it parses.
  - `classify_abstract`: under every configuration whose build knows exactly
    `assessment-commitment/1` (`∀ k, cfg.known k = decide (k = "assessment-commitment/1")`),
    `classify b` is `Records.classify cfg (abstractOf b)` (the model's classification, which
    `Records.lean` proves its invariants over), forgetting the payload (`toClass`).
  - `isRecordPrefix_headOf`: the model's `isRecordPrefix (headOf b)` (the guard of
    `inv_records`) is `startsWith RECORD_PREFIX b` (`is_record_entry`).
  - `entryRoute_iff`: `/add-entry`'s prefix refusal on bytes is `reserved (headOf b) = false`.
  - `recordRoute_sound`: what `/add-record`'s byte-level check (`recordRoute`: the entry parses,
    names the authenticated writer `w`, and `w`'s byte-level allowlists admit its kind and
    context) accepts parses as a valid record, classifies as it, and passes the model's guard
    `Records.recordOk cfg (asciiString w) (abstractOf b)`, under every configuration whose build
    knows exactly `assessment-commitment/1` and whose allowlists agree with the byte-level ones.
    One direction only: it is not proved that `recordOk` on the abstraction implies `recordRoute`
    (that would need `asciiString` injective). The configured-writer check
    (`authenticated_writer`) is the token's, not the bytes', and is not part of `recordRoute`.

What is not modelled here: the SHA-256 leaf hash (`SHA-256(0x00 ‖ entry)`, the vector file's
second value; Lean core has no SHA-256, and `tlog_core`'s own tests check it), and the
`MalformedRecord` error's payload.

The example entry of the format (the test vector in `crates/rpl-tlog`'s record vectors) is
checked here by the kernel: `parse example_bytes = some example_record` and
`encode example_record = example_bytes` (`example_parse`, `example_encode`).

All definitions use `DecidableEq UInt8` and `Bool` tests (not `BEq` on lists or strings, whose
core lemmas depend on `Classical.choice`).
-/

namespace ProvenanceLedger.RecordFormat

abbrev Bytes := List UInt8

def NL : UInt8 := 10
def SP : UInt8 := 32
def SLASH : UInt8 := 47

/-- `rpl-record/` -/
def RECORD_PREFIX : Bytes :=
  [114, 112, 108, 45, 114, 101, 99, 111, 114, 100, 47]
/-- `rpl-record/v1\n` -/
def RECORD_MAGIC : Bytes :=
  [114, 112, 108, 45, 114, 101, 99, 111, 114, 100, 47, 118, 49, 10]
/-- `rpl-seal-record/` -/
def SEAL_RECORD_PREFIX : Bytes :=
  [114, 112, 108, 45, 115, 101, 97, 108, 45, 114, 101, 99, 111, 114, 100, 47]
/-- `rpl-seal-nudge/` -/
def SEAL_NUDGE_PREFIX : Bytes :=
  [114, 112, 108, 45, 115, 101, 97, 108, 45, 110, 117, 100, 103, 101, 47]
def MAX_RECORD_LEN : Nat := 1024
/-- `assessment-commitment/1` -/
def AC_KIND : Bytes :=
  [97, 115, 115, 101, 115, 115, 109, 101, 110, 116, 45, 99, 111, 109, 109, 105, 116, 109, 101,
   110, 116, 47, 49]


/-! ## Byte classes and value grammars -/

def isLower (b : UInt8) : Bool := 97 ≤ b && b ≤ 122
def isDigit (b : UInt8) : Bool := 48 ≤ b && b ≤ 57
def isNonzeroDigit (b : UInt8) : Bool := 49 ≤ b && b ≤ 57
def isAlnum (b : UInt8) : Bool := isLower b || isDigit b
/-- `[a-z0-9-]` -/
def isSlugByte (b : UInt8) : Bool := isAlnum b || decide (b = 45)
/-- `[a-z0-9.-]` -/
def isSegByte (b : UInt8) : Bool := isSlugByte b || decide (b = 46)
/-- `[0-9a-f]` -/
def isHexLower (b : UInt8) : Bool := isDigit b || (97 ≤ b && b ≤ 102)

def headIs (p : UInt8 → Bool) : Bytes → Bool
  | [] => false
  | x :: _ => p x

def lastIs (p : UInt8 → Bool) : Bytes → Bool
  | [] => false
  | [x] => p x
  | _ :: xs => lastIs p xs

/-- Split at every occurrence of `sep` (always at least one part). -/
def splitOn (sep : UInt8) : Bytes → List Bytes
  | [] => [[]]
  | x :: xs =>
    if x = sep then [] :: splitOn sep xs
    else match splitOn sep xs with
      | [] => [[x]]
      | s :: ss => (x :: s) :: ss

/-- `writer`: `[a-z][a-z0-9-]{0,31}`. -/
def validWriter (v : Bytes) : Bool :=
  headIs isLower v && v.all isSlugByte && decide (v.length ≤ 32)

/-- A `context` segment: `[a-z0-9]` or `[a-z0-9][a-z0-9.-]*[a-z0-9]`. -/
def validSegment (s : Bytes) : Bool := headIs isAlnum s && lastIs isAlnum s && s.all isSegByte

/-- `context`: 1 to 128 bytes, `/`-separated segments. (That every byte is a lowercase letter,
a digit, `.`, `-` or `/` is implied by the segments; it is stated so that the byte class is read
off directly.) -/
def validContext (v : Bytes) : Bool :=
  v.all (fun b => isSegByte b || decide (b = SLASH)) && decide (1 ≤ v.length) &&
    decide (v.length ≤ 128) && (splitOn SLASH v).all validSegment

/-- `incident`: `[a-z0-9][a-z0-9-]{0,99}`. -/
def validIncident (v : Bytes) : Bool :=
  headIs isAlnum v && v.all isSlugByte && decide (v.length ≤ 100)

/-- A kind name: `[a-z][a-z0-9-]{0,62}`. -/
def validKindName (v : Bytes) : Bool :=
  headIs isLower v && v.all isSlugByte && decide (v.length ≤ 63)

/-- A version: `[1-9][0-9]{0,8}` (no leading zero). -/
def validVersion (v : Bytes) : Bool :=
  headIs isNonzeroDigit v && v.all isDigit && decide (v.length ≤ 9)

/-- A kind: `<name>/<version>` (exactly one `/`, since neither part contains one). -/
def validKind (v : Bytes) : Bool :=
  match splitOn SLASH v with
  | [n, ver] => validKindName n && validVersion ver
  | _ => false

/-- `commitment`: exactly 64 lowercase hex digits. -/
def validHex64 (v : Bytes) : Bool := v.all isHexLower && decide (v.length = 64)

/-! ## Hex -/

def hexDigit (n : UInt8) : UInt8 := if n < 10 then 48 + n else 87 + n
def hexVal (c : UInt8) : UInt8 := if c ≤ 57 then c - 48 else c - 87

def hexEncode : Bytes → Bytes
  | [] => []
  | x :: xs => hexDigit (x >>> 4) :: hexDigit (x &&& 15) :: hexEncode xs

def hexDecode : Bytes → Bytes
  | a :: b :: rest => (hexVal a <<< 4 ||| hexVal b) :: hexDecode rest
  | _ => []

theorem byte_split (x : UInt8) :
    (hexVal (hexDigit (x >>> 4)) <<< 4 ||| hexVal (hexDigit (x &&& 15))) = x ∧
      isHexLower (hexDigit (x >>> 4)) = true ∧ isHexLower (hexDigit (x &&& 15)) = true := by
  have h : ∀ n, n < 256 → (let x : UInt8 := n.toUInt8
      (hexVal (hexDigit (x >>> 4)) <<< 4 ||| hexVal (hexDigit (x &&& 15))) = x ∧
        isHexLower (hexDigit (x >>> 4)) = true ∧ isHexLower (hexDigit (x &&& 15)) = true) := by
    decide +kernel
  have := h x.toNat (UInt8.toNat_lt x)
  simp only [Nat.toUInt8_eq, UInt8.ofNat_toNat] at this
  exact this

theorem hex_pair (a b : UInt8) (ha : isHexLower a = true) (hb : isHexLower b = true) :
    hexDigit ((hexVal a <<< 4 ||| hexVal b) >>> 4) = a ∧
      hexDigit ((hexVal a <<< 4 ||| hexVal b) &&& 15) = b := by
  have hd : ∀ n, n < 256 → (let a : UInt8 := n.toUInt8
      isHexLower a = true → hexDigit (hexVal a) = a ∧ hexVal a < 16) := by decide +kernel
  have hn : ∀ u, u < 16 → ∀ v, v < 16 → (let x : UInt8 := (u.toUInt8 <<< 4 ||| v.toUInt8)
      x >>> 4 = u.toUInt8 ∧ x &&& 15 = v.toUInt8) := by decide +kernel
  have da := hd a.toNat (UInt8.toNat_lt a)
  have db := hd b.toNat (UInt8.toNat_lt b)
  simp only [Nat.toUInt8_eq, UInt8.ofNat_toNat] at da db
  obtain ⟨ea, la⟩ := da ha
  obtain ⟨eb, lb⟩ := db hb
  have := hn (hexVal a).toNat (UInt8.lt_iff_toNat_lt.1 la) (hexVal b).toNat
    (UInt8.lt_iff_toNat_lt.1 lb)
  simp only [Nat.toUInt8_eq, UInt8.ofNat_toNat] at this
  rw [this.1, this.2]
  exact ⟨ea, eb⟩

theorem hexDecode_hexEncode (c : Bytes) : hexDecode (hexEncode c) = c := by
  induction c with
  | nil => rfl
  | cons x xs ih => simp only [hexEncode, hexDecode, (byte_split x).1, ih]

theorem hexEncode_length (c : Bytes) : (hexEncode c).length = 2 * c.length := by
  induction c with
  | nil => rfl
  | cons x xs ih => simp only [hexEncode, List.length_cons, ih]; omega

theorem hexEncode_all (c : Bytes) : (hexEncode c).all isHexLower = true := by
  induction c with
  | nil => rfl
  | cons x xs ih =>
    simp only [hexEncode, List.all_cons, (byte_split x).2.1, (byte_split x).2.2, ih,
      Bool.and_self]

theorem hexEncode_hexDecode : ∀ (n : Nat) (h : Bytes), h.length = 2 * n →
    h.all isHexLower = true → hexEncode (hexDecode h) = h := by
  intro n
  induction n with
  | zero => intro h hl _; rw [List.eq_nil_of_length_eq_zero hl]; rfl
  | succ n ih =>
    intro h hl hall
    match h, hl with
    | a :: b :: rest, hl =>
      simp only [List.all_cons, Bool.and_eq_true] at hall
      simp only [List.length_cons] at hl
      simp only [hexDecode, hexEncode, (hex_pair a b hall.1 hall.2.1).1,
        (hex_pair a b hall.1 hall.2.1).2, ih rest (by omega) hall.2.2]

/-! ## Lines -/

/-- `p`'s bytes stripped from the front of `b`, if `b` starts with them. -/
def strip : Bytes → Bytes → Option Bytes
  | [], b => some b
  | _ :: _, [] => none
  | p :: ps, x :: xs => if p = x then strip ps xs else none

theorem strip_eq_some {p b r : Bytes} : strip p b = some r ↔ b = p ++ r := by
  induction p generalizing b with
  | nil => simp only [strip, Option.some.injEq, List.nil_append]
  | cons p ps ih =>
    cases b with
    | nil => simp only [strip, reduceCtorEq, List.cons_append]
    | cons x xs =>
      by_cases h : p = x
      · subst h; simp only [strip, ↓reduceIte, ih, List.cons_append, List.cons.injEq, true_and]
      · simp only [strip, h, ↓reduceIte, reduceCtorEq, List.cons_append, List.cons.injEq,
          false_iff, not_and]
        exact fun e => absurd e.symm h

theorem strip_append (p r : Bytes) : strip p (p ++ r) = some r := strip_eq_some.2 rfl

/-- Whether `b` starts with `p`. -/
def startsWith (p b : Bytes) : Bool := (strip p b).isSome

theorem startsWith_iff {p b : Bytes} : startsWith p b = true ↔ ∃ r, b = p ++ r := by
  unfold startsWith
  cases h : strip p b with
  | none =>
    simp only [Option.isSome_none, Bool.false_eq_true, false_iff, not_exists]
    intro r hr; rw [strip_eq_some.2 hr] at h; cases h
  | some r => simp only [Option.isSome_some, true_iff]; exact ⟨r, strip_eq_some.1 h⟩

/-- The line at the front of `b` (up to its first `\n`, which is consumed), and the rest. -/
def takeLine : Bytes → Option (Bytes × Bytes)
  | [] => none
  | x :: xs => if x = NL then some ([], xs) else (takeLine xs).map (fun p => (x :: p.1, p.2))

theorem takeLine_eq_some {b l r : Bytes} :
    takeLine b = some (l, r) ↔ b = l ++ NL :: r ∧ NL ∉ l := by
  induction b generalizing l r with
  | nil =>
    simp only [takeLine, reduceCtorEq, false_iff, not_and]
    intro h; exact absurd h.symm (by cases l <;> simp)
  | cons x xs ih =>
    by_cases hx : x = NL
    · subst hx
      simp only [takeLine, ↓reduceIte, Option.some.injEq, Prod.mk.injEq]
      constructor
      · intro ⟨hl, hr⟩; subst hl; subst hr; simp
      · intro ⟨hb, hn⟩
        cases l with
        | nil => simp only [List.nil_append, List.cons.injEq] at hb; exact ⟨rfl, hb.2⟩
        | cons y ys =>
          simp only [List.cons_append, List.cons.injEq] at hb
          exact absurd (hb.1 ▸ List.mem_cons_self) hn
    · simp only [takeLine, hx, ↓reduceIte]
      cases ht : takeLine xs with
      | none =>
        simp only [Option.map_none, reduceCtorEq, false_iff, not_and]
        intro hb hn
        cases l with
        | nil => simp only [List.nil_append, List.cons.injEq] at hb; exact hx hb.1
        | cons y ys =>
          simp only [List.cons_append, List.cons.injEq] at hb
          obtain ⟨_, hb⟩ := hb
          have := (ih (l := ys)).2 ⟨hb, fun h => hn (List.mem_cons_of_mem _ h)⟩
          rw [ht] at this; cases this
      | some p =>
        obtain ⟨l', r'⟩ := p
        have e := (ih (l := l')).1 (by rw [ht])
        simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq]
        constructor
        · intro ⟨hl, hr⟩
          subst hl; subst hr
          refine ⟨by rw [e.1]; rfl, ?_⟩
          intro hm
          rcases List.mem_cons.1 hm with h | h
          · exact hx h.symm
          · exact e.2 h
        · intro ⟨hb, hn⟩
          cases l with
          | nil => simp only [List.nil_append, List.cons.injEq] at hb; exact absurd hb.1 hx
          | cons y ys =>
            simp only [List.cons_append, List.cons.injEq] at hb
            obtain ⟨hy, hb⟩ := hb
            have := (ih (l := ys)).2 ⟨hb, fun h => hn (List.mem_cons_of_mem _ h)⟩
            rw [ht] at this
            simp only [Option.some.injEq, Prod.mk.injEq] at this
            exact ⟨by rw [hy, this.1], this.2⟩

/-- A field line `<name> <value>\n` (`name` includes the space) whose value passes `ok`. -/
def field (name : Bytes) (ok : Bytes → Bool) (b : Bytes) : Option (Bytes × Bytes) :=
  match strip name b with
  | none => none
  | some b' =>
    match takeLine b' with
    | none => none
    | some (v, r) => if ok v then some (v, r) else none

theorem field_eq_some {name : Bytes} {ok : Bytes → Bool} {b v r : Bytes} :
    field name ok b = some (v, r) ↔ b = name ++ (v ++ NL :: r) ∧ NL ∉ v ∧ ok v = true := by
  unfold field
  constructor
  · intro h
    split at h
    · cases h
    · next b' hs =>
      split at h
      · cases h
      · next v' r' ht =>
        split at h
        · next hok =>
          simp only [Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          obtain ⟨e, hn⟩ := takeLine_eq_some.1 ht
          exact ⟨by rw [strip_eq_some.1 hs, e], hn, hok⟩
        · cases h
  · intro ⟨hb, hn, hok⟩
    rw [hb, strip_append]
    simp only [takeLine_eq_some.2 ⟨rfl, hn⟩, hok, ↓reduceIte]

theorem field_append {name v r : Bytes} {ok : Bytes → Bool} (hn : NL ∉ v) (hok : ok v = true) :
    field name ok (name ++ (v ++ NL :: r)) = some (v, r) :=
  field_eq_some.2 ⟨rfl, hn, hok⟩

/-! ## Records -/

/-- A record of kind `assessment-commitment/1` (`AssessmentCommitment`): its kind, tier
(`platform-recorded`) and commitment version (`1`) are fixed by the kind. -/
structure Record where
  writer : Bytes
  context : Bytes
  incident : Bytes
  commitment : Bytes
deriving DecidableEq, Repr

/-- `AssessmentCommitment::new`'s checks. -/
def valid (r : Record) : Bool :=
  validWriter r.writer && validContext r.context && validIncident r.incident &&
    decide (r.commitment.length = 32)

/-- `kind assessment-commitment/1\n` -/
def KIND_LINE : Bytes :=
  [107, 105, 110, 100, 32, 97, 115, 115, 101, 115, 115, 109, 101, 110, 116, 45, 99, 111, 109, 109,
   105, 116, 109, 101, 110, 116, 47, 49, 10]
/-- `tier platform-recorded\n` -/
def TIER_LINE : Bytes :=
  [116, 105, 101, 114, 32, 112, 108, 97, 116, 102, 111, 114, 109, 45, 114, 101, 99, 111, 114, 100,
   101, 100, 10]
/-- `commitment-version 1\n` -/
def CVERSION_LINE : Bytes :=
  [99, 111, 109, 109, 105, 116, 109, 101, 110, 116, 45, 118, 101, 114, 115, 105, 111, 110, 32, 49,
   10]
/-- `writer ` -/
def WRITER : Bytes :=
  [119, 114, 105, 116, 101, 114, 32]
/-- `context ` -/
def CONTEXT : Bytes :=
  [99, 111, 110, 116, 101, 120, 116, 32]
/-- `incident ` -/
def INCIDENT : Bytes :=
  [105, 110, 99, 105, 100, 101, 110, 116, 32]
/-- `commitment ` -/
def COMMITMENT : Bytes :=
  [99, 111, 109, 109, 105, 116, 109, 101, 110, 116, 32]
/-- `kind ` -/
def KIND : Bytes :=
  [107, 105, 110, 100, 32]
-- each byte constant is its string's UTF-8 (core's `String.toList` and `String.toUTF8` depend on
-- `Classical.choice`, so the constants the theorems use are byte lists, tied to their strings here)
#guard RECORD_PREFIX == "rpl-record/".toUTF8.toList
#guard RECORD_MAGIC == "rpl-record/v1\n".toUTF8.toList
#guard SEAL_RECORD_PREFIX == "rpl-seal-record/".toUTF8.toList
#guard SEAL_NUDGE_PREFIX == "rpl-seal-nudge/".toUTF8.toList
#guard AC_KIND == "assessment-commitment/1".toUTF8.toList
#guard KIND_LINE == "kind assessment-commitment/1\n".toUTF8.toList
#guard TIER_LINE == "tier platform-recorded\n".toUTF8.toList
#guard CVERSION_LINE == "commitment-version 1\n".toUTF8.toList
#guard WRITER == "writer ".toUTF8.toList
#guard CONTEXT == "context ".toUTF8.toList
#guard INCIDENT == "incident ".toUTF8.toList
#guard COMMITMENT == "commitment ".toUTF8.toList
#guard KIND == "kind ".toUTF8.toList

/-- The fixed head: the magic, the kind line and the tier line. -/
def HEAD : Bytes := RECORD_MAGIC ++ KIND_LINE ++ TIER_LINE

/-- The lines after the head. -/
def body (r : Record) : Bytes :=
  WRITER ++ (r.writer ++ NL :: (CONTEXT ++ (r.context ++ NL :: (INCIDENT ++
    (r.incident ++ NL :: (CVERSION_LINE ++ (COMMITMENT ++ (hexEncode r.commitment ++ [NL]))))))))

/-- `to_bytes`. -/
def encode (r : Record) : Bytes := HEAD ++ body r

/-- `from_bytes`, without the length check. -/
def parseBody (b : Bytes) : Option Record :=
  match strip HEAD b with
  | none => none
  | some b =>
  match field WRITER validWriter b with
  | none => none
  | some (w, b) =>
  match field CONTEXT validContext b with
  | none => none
  | some (c, b) =>
  match field INCIDENT validIncident b with
  | none => none
  | some (i, b) =>
  match strip CVERSION_LINE b with
  | none => none
  | some b =>
  match field COMMITMENT validHex64 b with
  | none => none
  | some (h, b) => if b = [] then some ⟨w, c, i, hexDecode h⟩ else none

/-- `from_bytes`: at most `MAX_RECORD_LEN` bytes, then the grammar. -/
def parse (b : Bytes) : Option Record :=
  if b.length ≤ MAX_RECORD_LEN then parseBody b else none

/-! ### Value grammars exclude `\n` -/

theorem not_mem_of_all {p : UInt8 → Bool} {v : Bytes} {x : UInt8} (h : v.all p = true)
    (hx : p x = false) : x ∉ v := by
  intro hm
  have := List.all_eq_true.1 h x hm
  rw [hx] at this; cases this

theorem validWriter_nl {v : Bytes} (h : validWriter v = true) : NL ∉ v := by
  simp only [validWriter, Bool.and_eq_true] at h
  exact not_mem_of_all h.1.2 (by decide)

theorem validContext_nl {v : Bytes} (h : validContext v = true) : NL ∉ v := by
  simp only [validContext, Bool.and_eq_true] at h
  exact not_mem_of_all h.1.1.1 (by decide)

theorem validIncident_nl {v : Bytes} (h : validIncident v = true) : NL ∉ v := by
  simp only [validIncident, Bool.and_eq_true] at h
  exact not_mem_of_all h.1.2 (by decide)

theorem validHex64_nl {v : Bytes} (h : validHex64 v = true) : NL ∉ v := by
  simp only [validHex64, Bool.and_eq_true] at h
  exact not_mem_of_all h.1 (by decide)

/-! ### Canonicity and round trip -/

theorem parseBody_eq_some {b : Bytes} {r : Record} (h : parseBody b = some r) :
    ∃ hx, b = HEAD ++ (WRITER ++ (r.writer ++ NL :: (CONTEXT ++ (r.context ++ NL :: (INCIDENT ++
      (r.incident ++ NL :: (CVERSION_LINE ++ (COMMITMENT ++ (hx ++ [NL]))))))))) ∧
      validWriter r.writer = true ∧ validContext r.context = true ∧
      validIncident r.incident = true ∧ validHex64 hx = true ∧ r.commitment = hexDecode hx := by
  unfold parseBody at h
  split at h
  · cases h
  · next b1 h1 =>
    split at h
    · cases h
    · next w b2 h2 =>
      split at h
      · cases h
      · next c b3 h3 =>
        split at h
        · cases h
        · next i b4 h4 =>
          split at h
          · cases h
          · next b5 h5 =>
            split at h
            · cases h
            · next hx b6 h6 =>
              split at h
              · next he =>
                simp only [Option.some.injEq] at h
                subst h; subst he
                have e1 := strip_eq_some.1 h1
                obtain ⟨e2, _, ok2⟩ := field_eq_some.1 h2
                obtain ⟨e3, _, ok3⟩ := field_eq_some.1 h3
                obtain ⟨e4, _, ok4⟩ := field_eq_some.1 h4
                have e5 := strip_eq_some.1 h5
                obtain ⟨e6, _, ok6⟩ := field_eq_some.1 h6
                exact ⟨hx, by rw [e1, e2, e3, e4, e5, e6], ok2, ok3, ok4, ok6, rfl⟩
              · cases h

/-- What `parse` returns is valid. -/
theorem parse_valid {b : Bytes} {r : Record} (h : parse b = some r) : valid r = true := by
  unfold parse at h
  split at h
  · obtain ⟨hx, _, hw, hc, hi, hh, hcm⟩ := parseBody_eq_some h
    simp only [validHex64, Bool.and_eq_true, decide_eq_true_eq] at hh
    have hl : hx.length = 2 * 32 := hh.2
    have := hexEncode_hexDecode 32 hx hl hh.1
    have hlen := hexEncode_length (hexDecode hx)
    rw [this] at hlen
    simp only [valid, hw, hc, hi, Bool.true_and, decide_eq_true_eq, hcm]
    omega
  · cases h

/-- **Canonicity**: a parsed record re-encodes to exactly the bytes it was parsed from. So there
is one encoding per record. -/
theorem parse_canonical {b : Bytes} {r : Record} (h : parse b = some r) : encode r = b := by
  unfold parse at h
  split at h
  · obtain ⟨hx, hb, _, _, _, hh, hcm⟩ := parseBody_eq_some h
    simp only [validHex64, Bool.and_eq_true, decide_eq_true_eq] at hh
    have := hexEncode_hexDecode 32 hx hh.2 hh.1
    rw [hb, encode, body, hcm, this]
  · cases h

theorem encode_length {r : Record} (hv : valid r = true) : (encode r).length ≤ 450 := by
  simp only [valid, validWriter, validContext, validIncident, Bool.and_eq_true,
    decide_eq_true_eq] at hv
  have hc := hexEncode_length r.commitment
  simp only [encode, body, List.length_append, List.length_cons, List.length_nil, hc]
  have : HEAD.length = 66 := by decide
  have : WRITER.length = 7 := by decide
  have : CONTEXT.length = 8 := by decide
  have : INCIDENT.length = 9 := by decide
  have : CVERSION_LINE.length = 21 := by decide
  have : COMMITMENT.length = 11 := by decide
  omega

/-- **Round trip**: a valid record parses back from its encoding. -/
theorem parse_encode {r : Record} (hv : valid r = true) : parse (encode r) = some r := by
  have hl := encode_length hv
  have hv' := hv
  simp only [valid, Bool.and_eq_true, decide_eq_true_eq] at hv'
  obtain ⟨⟨⟨hw, hc⟩, hi⟩, hlen⟩ := hv'
  have hhex : validHex64 (hexEncode r.commitment) = true := by
    simp only [validHex64, hexEncode_all, hexEncode_length, hlen, Bool.true_and]; decide
  unfold parse
  simp only [show (encode r).length ≤ MAX_RECORD_LEN from by unfold MAX_RECORD_LEN; omega,
    ↓reduceIte]
  unfold parseBody encode body
  simp only [strip_append, field_append (validWriter_nl hw) hw, field_append (validContext_nl hc) hc,
    field_append (validIncident_nl hi) hi, field_append (validHex64_nl hhex) hhex,
    ↓reduceIte, hexDecode_hexEncode]

/-- The number of `\n` bytes. -/
def nlCount : Bytes → Nat
  | [] => 0
  | x :: xs => (if x = NL then 1 else 0) + nlCount xs

theorem nlCount_append (a b : Bytes) : nlCount (a ++ b) = nlCount a + nlCount b := by
  induction a with
  | nil => simp [nlCount]
  | cons x xs ih => simp only [List.cons_append, nlCount, ih]; omega

theorem nlCount_eq_zero {a : Bytes} : nlCount a = 0 ↔ NL ∉ a := by
  induction a with
  | nil => simp [nlCount]
  | cons x xs ih =>
    by_cases hx : x = NL
    · subst hx; simp [nlCount]
    · simp only [nlCount, hx, ↓reduceIte, Nat.zero_add, ih, List.mem_cons, not_or]
      exact ⟨fun h => ⟨fun e => hx e.symm, h⟩, fun h => h.2⟩

/-- An encoding has eight `\n` bytes, plus those in its writer, context and incident. -/
theorem nlCount_encode (r : Record) :
    nlCount (encode r) = 8 + nlCount r.writer + nlCount r.context + nlCount r.incident := by
  have hx : nlCount (hexEncode r.commitment) = 0 :=
    nlCount_eq_zero.2 (not_mem_of_all (hexEncode_all r.commitment) (by decide))
  have : nlCount HEAD = 3 := by decide
  have : nlCount WRITER = 0 := by decide
  have : nlCount CONTEXT = 0 := by decide
  have : nlCount INCIDENT = 0 := by decide
  have : nlCount CVERSION_LINE = 1 := by decide
  have : nlCount COMMITMENT = 0 := by decide
  simp only [encode, body, nlCount_append, nlCount, hx, ↓reduceIte]
  omega

/-- Two lines, each ended by its first `\n`, are equal with what follows them. -/
theorem line_eq {a b x y : Bytes} (ha : NL ∉ a) (hb : NL ∉ b) (h : a ++ NL :: x = b ++ NL :: y) :
    a = b ∧ x = y := by
  have e₁ : takeLine (a ++ NL :: x) = some (a, x) := takeLine_eq_some.2 ⟨rfl, ha⟩
  rw [h, takeLine_eq_some.2 ⟨rfl, hb⟩] at e₁
  simp only [Option.some.injEq, Prod.mk.injEq] at e₁
  exact ⟨e₁.1.symm, e₁.2.symm⟩

/-- `encode` is injective on valid records: one valid record's encoding is no other record's,
valid or not (its eight `\n` bytes leave none for the other's fields). -/
theorem encode_injective {r₁ r₂ : Record} (h₁ : valid r₁ = true) (he : encode r₁ = encode r₂) :
    r₁ = r₂ := by
  have hv := h₁
  simp only [valid, Bool.and_eq_true] at hv
  obtain ⟨⟨⟨hw, hc⟩, hi⟩, _⟩ := hv
  have n₁ := nlCount_encode r₁
  have n₂ := nlCount_encode r₂
  rw [nlCount_eq_zero.2 (validWriter_nl hw), nlCount_eq_zero.2 (validContext_nl hc),
    nlCount_eq_zero.2 (validIncident_nl hi)] at n₁
  rw [he] at n₁
  have hw₂ : NL ∉ r₂.writer := nlCount_eq_zero.1 (by omega)
  have hc₂ : NL ∉ r₂.context := nlCount_eq_zero.1 (by omega)
  have hi₂ : NL ∉ r₂.incident := nlCount_eq_zero.1 (by omega)
  simp only [encode, body, List.append_cancel_left_eq] at he
  obtain ⟨ew, he⟩ := line_eq (validWriter_nl hw) hw₂ he
  simp only [List.append_cancel_left_eq] at he
  obtain ⟨ec, he⟩ := line_eq (validContext_nl hc) hc₂ he
  simp only [List.append_cancel_left_eq] at he
  obtain ⟨ei, he⟩ := line_eq (validIncident_nl hi) hi₂ he
  simp only [List.append_cancel_left_eq, List.append_cancel_right_eq] at he
  have em : r₁.commitment = r₂.commitment := by
    rw [← hexDecode_hexEncode r₁.commitment, he, hexDecode_hexEncode]
  cases r₁; cases r₂
  simp only at ew ec ei em
  rw [ew, ec, ei, em]

/-! ## Prefixes -/

/-- `rpl-record/`, `rpl-seal-record/` and `rpl-seal-nudge/` are pairwise non-prefixes of one
another (they differ at byte 4: `r` against `s`), and neither seal prefix is a prefix of
`rpl-record/v1\n`. -/
theorem prefixes_not_prefix :
    startsWith RECORD_PREFIX SEAL_RECORD_PREFIX = false ∧
    startsWith SEAL_RECORD_PREFIX RECORD_PREFIX = false ∧
    startsWith RECORD_PREFIX SEAL_NUDGE_PREFIX = false ∧
    startsWith SEAL_NUDGE_PREFIX RECORD_PREFIX = false ∧
    startsWith SEAL_RECORD_PREFIX SEAL_NUDGE_PREFIX = false ∧
    startsWith SEAL_NUDGE_PREFIX SEAL_RECORD_PREFIX = false ∧
    startsWith RECORD_PREFIX RECORD_MAGIC = true := by
  decide

/-- Two prefixes of one byte string: the shorter is a prefix of the longer. -/
theorem prefix_of_common {p q r s : Bytes} (h : p ++ r = q ++ s) (hl : p.length ≤ q.length) :
    startsWith p q = true := by
  rw [startsWith_iff]
  have e := congrArg (List.take p.length) h
  rw [List.take_append_of_le_length (Nat.le_refl _), List.take_of_length_le (Nat.le_refl _),
    List.take_append_of_le_length hl] at e
  refine ⟨q.drop p.length, ?_⟩
  conv => lhs; rw [← List.take_append_drop p.length q]
  rw [← e]

/-- **No entry starts with two of the prefixes.** -/
theorem startsWith_disjoint {b : Bytes} :
    ¬ (startsWith RECORD_PREFIX b = true ∧ startsWith SEAL_RECORD_PREFIX b = true) ∧
    ¬ (startsWith RECORD_PREFIX b = true ∧ startsWith SEAL_NUDGE_PREFIX b = true) ∧
    ¬ (startsWith SEAL_RECORD_PREFIX b = true ∧ startsWith SEAL_NUDGE_PREFIX b = true) := by
  have key : ∀ p q : Bytes, p.length ≤ q.length → startsWith p q = false →
      ¬ (startsWith p b = true ∧ startsWith q b = true) := by
    intro p q hl hpq ⟨hp, hq⟩
    obtain ⟨r, hr⟩ := startsWith_iff.1 hp
    obtain ⟨s, hs⟩ := startsWith_iff.1 hq
    rw [prefix_of_common (hr.symm.trans hs) hl] at hpq; cases hpq
  obtain ⟨h1, -, h3, -, h5, -⟩ := prefixes_not_prefix
  refine ⟨key _ _ (by decide) h1, key _ _ (by decide) h3, ?_⟩
  intro ⟨ha, hb⟩
  exact key SEAL_NUDGE_PREFIX SEAL_RECORD_PREFIX (by decide) prefixes_not_prefix.2.2.2.2.2.1
    ⟨hb, ha⟩

/-- None of the prefixes starts with a genesis format byte (`0x02`, `0x03`). -/
theorem prefixes_not_genesis :
    ∀ p ∈ [RECORD_PREFIX, SEAL_RECORD_PREFIX, SEAL_NUDGE_PREFIX],
      headIs (fun x => decide (x = 2) || decide (x = 3)) p = false := by
  decide

theorem startsWith_append {p q r : Bytes} (h : startsWith p q = true) :
    startsWith p (q ++ r) = true := by
  obtain ⟨s, hs⟩ := startsWith_iff.1 h
  exact startsWith_iff.2 ⟨s ++ r, by rw [hs, List.append_assoc]⟩

theorem encode_eq (r : Record) :
    encode r = RECORD_MAGIC ++ (KIND_LINE ++ (TIER_LINE ++ body r)) := by
  simp only [encode, HEAD, List.append_assoc]

/-- **Every encoded record starts with `rpl-record/v1\n` and with neither seal prefix, and its
first byte is `r` (`0x72`), neither genesis format byte.** -/
theorem encode_prefixes (r : Record) :
    startsWith RECORD_MAGIC (encode r) = true ∧ startsWith RECORD_PREFIX (encode r) = true ∧
      startsWith SEAL_RECORD_PREFIX (encode r) = false ∧
      startsWith SEAL_NUDGE_PREFIX (encode r) = false ∧ (encode r).head? = some 0x72 := by
  have ht := encode_eq r
  have hm : startsWith RECORD_MAGIC (encode r) = true := startsWith_iff.2 ⟨_, ht⟩
  have hp : startsWith RECORD_PREFIX (encode r) = true := by
    rw [ht]; exact startsWith_append prefixes_not_prefix.2.2.2.2.2.2
  refine ⟨hm, hp, ?_, ?_, by rw [ht]; rfl⟩
  · cases h : startsWith SEAL_RECORD_PREFIX (encode r)
    · rfl
    · exact absurd ⟨hp, h⟩ startsWith_disjoint.1
  · cases h : startsWith SEAL_NUDGE_PREFIX (encode r)
    · rfl
    · exact absurd ⟨hp, h⟩ startsWith_disjoint.2.1

/-! ## Classification -/

/-- `EntryClass`; leaf 0, the genesis, is handled by the caller (by index). -/
inductive EntryClass
  | sealRecord
  | sealNudge
  | record (r : Record)
  | unknownRecordVersion
  | unknownRecordKind (k : Bytes)
  | malformedRecord
  | other
deriving DecidableEq, Repr

/-- The kind line after the magic, if it is well-formed (`kind <name>/<version>\n`). -/
def kindLine (b : Bytes) : Option Bytes :=
  match field KIND validKind b with
  | some (k, _) => some k
  | none => none

/-- The first line of an `rpl-record/` entry: `rpl-record/v1` (with the bytes after it), another
canonical version `rpl-record/v<N>` (`N` matching `[1-9][0-9]{0,8}`, `N ≠ 1`), or anything else. -/
inductive Magic
  | v1 (rest : Bytes)
  | other
  | bad
deriving DecidableEq, Repr

/-- `v<N>\n` with `N` a canonical version: `N`, and the bytes after the line. -/
def versionLine (b : Bytes) : Option (Bytes × Bytes) :=
  match strip [118] b with
  | none => none
  | some r =>
    match takeLine r with
    | none => none
    | some (n, rest) => if validVersion n then some (n, rest) else none

/-- An `rpl-record/` entry's first line. -/
def magicOf (b : Bytes) : Magic :=
  match strip RECORD_PREFIX b with
  | none => .bad
  | some r =>
    match versionLine r with
    | none => .bad
    | some (n, rest) => if n = [49] then .v1 rest else .other

/-- How `classify` reads an entry starting with `rpl-record/`: a first line other than a canonical
version line is malformed; another version is skipped; in v1, a malformed kind line is malformed,
an unknown kind is skipped, and the known kind must parse. -/
def recordClass (b : Bytes) : EntryClass :=
  match magicOf b with
  | .bad => .malformedRecord
  | .other => .unknownRecordVersion
  | .v1 rest =>
    match kindLine rest with
    | none => .malformedRecord
    | some k =>
      if k = AC_KIND then
        match parse b with
        | some r => .record r
        | none => .malformedRecord
      else .unknownRecordKind k

/-- `classify`. -/
def classify (b : Bytes) : EntryClass :=
  if startsWith SEAL_RECORD_PREFIX b then .sealRecord
  else if startsWith SEAL_NUDGE_PREFIX b then .sealNudge
  else if startsWith RECORD_PREFIX b then recordClass b
  else .other

theorem validKind_ac : validKind AC_KIND = true := by decide

/-- An encoded record's first line is `rpl-record/v1`. -/
theorem magicOf_encode (r : Record) :
    magicOf (encode r) = .v1 (KIND_LINE ++ (TIER_LINE ++ body r)) := by
  have he : encode r =
      RECORD_PREFIX ++ ([118] ++ ([49] ++ NL :: (KIND_LINE ++ (TIER_LINE ++ body r)))) := by
    rw [encode_eq]; rfl
  have ht : takeLine ([49] ++ NL :: (KIND_LINE ++ (TIER_LINE ++ body r))) =
      some ([49], KIND_LINE ++ (TIER_LINE ++ body r)) :=
    takeLine_eq_some.2 ⟨rfl, not_mem_of_all (p := isDigit) (by decide) (by decide)⟩
  have hv : validVersion [49] = true := by decide
  unfold magicOf
  rw [he, strip_append]
  simp only [versionLine, strip_append, ht, hv, ↓reduceIte]

/-- The kind line of an encoded record is `assessment-commitment/1`. -/
theorem kindLine_encode (r : Record) :
    kindLine (KIND_LINE ++ (TIER_LINE ++ body r)) = some AC_KIND := by
  have hk : KIND_LINE = KIND ++ (AC_KIND ++ [NL]) := by decide
  unfold kindLine
  rw [hk, List.append_assoc, List.append_assoc, List.singleton_append,
    field_append (not_mem_of_all (p := fun x => isSlugByte x || decide (x = SLASH)) (v := AC_KIND)
      (by decide) (by decide)) validKind_ac]

/-- **An encoded valid record classifies as itself.** -/
theorem classify_encode {r : Record} (hv : valid r = true) : classify (encode r) = .record r := by
  obtain ⟨_, hp, hs, hn, _⟩ := encode_prefixes r
  simp only [classify, hs, hn, hp, recordClass, magicOf_encode, kindLine_encode, ↓reduceIte,
    parse_encode hv, Bool.false_eq_true]

/-- What `recordClass` can return. -/
theorem recordClass_cases (b : Bytes) :
    recordClass b = .malformedRecord ∨ recordClass b = .unknownRecordVersion ∨
      (∃ k, recordClass b = .unknownRecordKind k) ∨
      ∃ r, recordClass b = .record r ∧ parse b = some r := by
  unfold recordClass
  split
  · exact Or.inl rfl
  · exact Or.inr (Or.inl rfl)
  · split
    · exact Or.inl rfl
    · split
      · split
        · next r hp => exact Or.inr (Or.inr (Or.inr ⟨r, rfl, hp⟩))
        · exact Or.inl rfl
      · next k _ _ => exact Or.inr (Or.inr (Or.inl ⟨k, rfl⟩))

/-- **`classify` yields `record r` exactly for the bytes that parse as `r`.** -/
theorem classify_record_iff {b : Bytes} {r : Record} :
    classify b = .record r ↔ parse b = some r := by
  constructor
  · intro h
    unfold classify at h
    split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · rcases recordClass_cases b with e | e | ⟨_, e⟩ | ⟨r', e, hp⟩ <;> rw [e] at h
          · cases h
          · cases h
          · cases h
          · simp only [EntryClass.record.injEq] at h; rw [← h]; exact hp
        · cases h
  · intro h
    rw [← parse_canonical h]
    exact classify_encode (parse_valid h)

theorem classify_sealRecord_iff {b : Bytes} :
    classify b = .sealRecord ↔ startsWith SEAL_RECORD_PREFIX b = true := by
  unfold classify
  constructor
  · intro h
    split at h
    · assumption
    · split at h
      · cases h
      · split at h
        · rcases recordClass_cases b with e | e | ⟨_, e⟩ | ⟨_, e, _⟩ <;> rw [e] at h <;>
            cases h
        · cases h
  · intro h; simp only [h, ↓reduceIte]

theorem classify_sealNudge_iff {b : Bytes} :
    classify b = .sealNudge ↔ startsWith SEAL_NUDGE_PREFIX b = true := by
  unfold classify
  constructor
  · intro h
    split at h
    · cases h
    · split at h
      · assumption
      · split at h
        · rcases recordClass_cases b with e | e | ⟨_, e⟩ | ⟨_, e, _⟩ <;> rw [e] at h <;>
            cases h
        · cases h
  · intro h
    have : startsWith SEAL_RECORD_PREFIX b = false := by
      cases h' : startsWith SEAL_RECORD_PREFIX b
      · rfl
      · exact absurd ⟨h', h⟩ startsWith_disjoint.2.2
    simp only [this, h, ↓reduceIte, Bool.false_eq_true]

/-- An entry starting with a genesis format byte (`0x02`, `0x03`) is `other`: past leaf 0 it is
an opaque entry (leaf 0 is the genesis by index, not by its first byte). -/
theorem classify_genesisFmt {b : Bytes}
    (h : headIs (fun x => decide (x = 2) || decide (x = 3)) b = true) : classify b = .other := by
  have none_of : ∀ p, headIs (fun x => decide (x = 2) || decide (x = 3)) p = false → p ≠ [] →
      startsWith p b = false := by
    intro p hp hne
    cases hs : startsWith p b
    · rfl
    · obtain ⟨t, ht⟩ := startsWith_iff.1 hs
      subst ht
      cases p with
      | nil => exact absurd rfl hne
      | cons x xs =>
        simp only [List.cons_append, headIs] at h hp
        rw [hp] at h; cases h
  have := prefixes_not_genesis
  simp only [List.mem_cons, List.mem_nil_iff, or_false, forall_eq_or_imp, forall_eq] at this
  simp only [classify, none_of _ this.1 (by decide), none_of _ this.2.1 (by decide),
    none_of _ this.2.2 (by decide), Bool.false_eq_true, ↓reduceIte]

/-! ## The bridge to `records.qnt`'s abstraction -/

/-- The byte prefix an entry starts with (`Records.Head`). -/
def headOf (b : Bytes) : Records.Head :=
  if startsWith SEAL_RECORD_PREFIX b then .sealRecord
  else if startsWith SEAL_NUDGE_PREFIX b then .sealNudge
  else if startsWith RECORD_PREFIX b then
    (match magicOf b with
     | .v1 _ => .recV1
     | .other => .recOther
     | .bad => .recBadVersion)
  else if headIs (fun x => decide (x = 2) || decide (x = 3)) b then .genesisFmt
  else .opaque

/-- **The model's `isRecordPrefix` is `is_record_entry` on bytes**: an entry's head is one of the
three `rpl-record/` heads exactly when it starts with `rpl-record/`. -/
theorem isRecordPrefix_headOf (b : Bytes) :
    Records.isRecordPrefix (headOf b) = startsWith RECORD_PREFIX b := by
  unfold headOf
  cases h1 : startsWith SEAL_RECORD_PREFIX b
  · cases h2 : startsWith SEAL_NUDGE_PREFIX b
    · cases h3 : startsWith RECORD_PREFIX b
      · simp only [Bool.false_eq_true, ↓reduceIte]
        split <;> rfl
      · simp only [Bool.false_eq_true, ↓reduceIte]
        cases magicOf b <;> rfl
    · have : startsWith RECORD_PREFIX b = false := by
        cases h : startsWith RECORD_PREFIX b
        · rfl
        · exact absurd ⟨h, h2⟩ startsWith_disjoint.2.1
      simp only [this, Bool.false_eq_true, ↓reduceIte]; rfl
  · have : startsWith RECORD_PREFIX b = false := by
      cases h : startsWith RECORD_PREFIX b
      · rfl
      · exact absurd ⟨h, h1⟩ startsWith_disjoint.1
    simp only [this, ↓reduceIte]; rfl

/-- An encoded record's head is `recV1`. -/
theorem headOf_encode (r : Record) : headOf (encode r) = .recV1 := by
  obtain ⟨_, hp, hs, hn, _⟩ := encode_prefixes r
  simp only [headOf, hs, hn, hp, magicOf_encode, Bool.false_eq_true, ↓reduceIte]

/-- A byte string as a `String`, byte by byte (byte `b` is the character `U+00<b>`): for a
record's fields, which are ASCII, their text. -/
def asciiString (bs : Bytes) : String := String.ofList (bs.map fun b => Char.ofNat b.toNat)

theorem asciiString_AC_KIND : asciiString AC_KIND = "assessment-commitment/1" := by decide

/-- Of an entry's kind, the abstraction keeps whether its kind line is well-formed (`none` if not)
and whether the kind is known (`assessment-commitment/1`, or `"unknown"`, which is no valid kind
name: `Records.classify` reads only these two facts). -/
def kindAbs (b : Bytes) : Option String :=
  match magicOf b with
  | .v1 rest =>
    match kindLine rest with
    | none => none
    | some k => some (if k = AC_KIND then "assessment-commitment/1" else "unknown")
  | _ => none

/-- An entry's abstraction (`records.qnt`'s `Entry`): its head (`headOf`), its kind (`kindAbs`),
the writer and the context of the record it parses as (`asciiString`; `""` if it doesn't parse),
and whether it parses. -/
def abstractOf (b : Bytes) : Records.Entry :=
  ⟨headOf b, ((parse b).map fun r => asciiString r.writer).getD "", kindAbs b,
    ((parse b).map fun r => asciiString r.context).getD "", (parse b).isSome⟩

/-- `EntryClass`, forgetting the payloads (`Records.Class`). -/
def toClass : EntryClass → Records.Class
  | .sealRecord => .sealRecord
  | .sealNudge => .sealNudge
  | .record _ => .record
  | .unknownRecordVersion => .unknownVersion
  | .unknownRecordKind _ => .unknownKind
  | .malformedRecord => .malformed
  | .other => .other

/-- **The byte-level classification is the model's**: under any configuration whose build knows
exactly `assessment-commitment/1` (as this build does), `classify b`, forgetting its payload, is
`Records.classify` of `b`'s abstraction. So `Records.lean`'s reader theorems, proved over the
abstraction, are about what `classify` returns on the log's bytes. -/
theorem classify_abstract {cfg : Records.Config}
    (hk : ∀ k, cfg.known k = decide (k = "assessment-commitment/1")) (b : Bytes) :
    toClass (classify b) = Records.classify cfg (abstractOf b) := by
  unfold classify abstractOf headOf kindAbs recordClass
  by_cases h1 : startsWith SEAL_RECORD_PREFIX b = true
  · simp only [h1, ↓reduceIte, toClass, Records.classify]
  · simp only [h1, Bool.false_eq_true, ↓reduceIte]
    by_cases h2 : startsWith SEAL_NUDGE_PREFIX b = true
    · simp only [h2, ↓reduceIte, toClass, Records.classify]
    · simp only [h2, Bool.false_eq_true, ↓reduceIte]
      by_cases h3 : startsWith RECORD_PREFIX b = true
      · simp only [h3, ↓reduceIte]
        cases magicOf b with
        | bad => simp only [toClass, Records.classify]
        | other => simp only [toClass, Records.classify]
        | v1 rest =>
          cases hkl : kindLine rest with
          | none => simp only [hkl, toClass, Records.classify]
          | some k =>
            by_cases hac : k = AC_KIND
            · simp only [hkl, hac, ↓reduceIte, Records.classify, hk, decide_true]
              cases hp : parse b with
              | none => simp only [toClass, Option.isSome_none, Bool.false_eq_true, ↓reduceIte]
              | some r => simp only [toClass, Option.isSome_some, ↓reduceIte]
            · have hne : decide ("unknown" = "assessment-commitment/1") = false := by decide
              simp only [hkl, hac, ↓reduceIte, Records.classify, hk, hne, toClass,
                Bool.false_eq_true]
      · simp only [h3, Bool.false_eq_true, ↓reduceIte]
        split <;> simp only [toClass, Records.classify]

/-- `/add-entry`'s prefix refusal, on bytes. -/
def entryRoute (b : Bytes) : Bool :=
  !startsWith RECORD_PREFIX b && !startsWith SEAL_RECORD_PREFIX b &&
    !startsWith SEAL_NUDGE_PREFIX b

/-- **`/add-entry`'s byte-level refusal is the model's**: it admits exactly the entries whose head
`reserved` doesn't refuse. -/
theorem entryRoute_iff (b : Bytes) : entryRoute b = !Records.reserved (headOf b) := by
  unfold entryRoute headOf
  cases startsWith SEAL_RECORD_PREFIX b <;> cases startsWith SEAL_NUDGE_PREFIX b <;>
    cases startsWith RECORD_PREFIX b <;> cases magicOf b <;>
    cases headIs (fun x => decide (x = 2) || decide (x = 3)) b <;> rfl

/-- `/add-record`'s check on bytes (`Record::from_bytes`, then `in_scope`), for writer `w`, whom
its token authenticated (`authenticated_writer`, which returns only configured writers): the entry
parses (so its kind is `assessment-commitment/1`, the one kind this build knows), names `w`, and
`w`'s allowlists admit its kind (`allowedKinds`) and its context (`allowed`). -/
def recordRoute (allowedKinds allowed : Bytes → Bytes → Bool) (w b : Bytes) : Bool :=
  match parse b with
  | some r => decide (r.writer = w) && allowedKinds w AC_KIND && allowed w r.context
  | none => false

/-- What a parsed entry's abstraction is. -/
theorem abstractOf_of_parse {b : Bytes} {r : Record} (hp : parse b = some r) :
    abstractOf b =
      ⟨.recV1, asciiString r.writer, some "assessment-commitment/1", asciiString r.context, true⟩ := by
  have hb := parse_canonical hp
  have hh : headOf b = .recV1 := by rw [← hb]; exact headOf_encode r
  have hk : kindAbs b = some "assessment-commitment/1" := by
    rw [← hb]
    simp only [kindAbs, magicOf_encode, kindLine_encode, ↓reduceIte]
  simp only [abstractOf, hh, hk, hp, Option.map_some, Option.getD_some, Option.isSome_some]

/-- **What `/add-record` accepts on bytes passes the model's `recordOk`**: the entry parses as a
valid record that names the authenticated writer and has an allowlisted kind and context, it
classifies as that record, its abstraction is a well-formed `recV1` entry of kind
`assessment-commitment/1` naming the writer, and `Records.recordOk` holds of it for the writer,
under any configuration that agrees with the byte-level allowlists and whose build knows exactly
`assessment-commitment/1`. (Soundness only: the model's guard admits no fewer entries than the
route; the converse is not stated.) -/
theorem recordRoute_sound {cfg : Records.Config} {allowedKinds allowed : Bytes → Bytes → Bool}
    {w b : Bytes} (hk : ∀ k, cfg.known k = decide (k = "assessment-commitment/1"))
    (hkinds : ∀ w k, cfg.kinds (asciiString w) (asciiString k) = allowedKinds w k)
    (hctx : ∀ w c, cfg.contexts (asciiString w) (asciiString c) = allowed w c)
    (h : recordRoute allowedKinds allowed w b = true) :
    ∃ r, parse b = some r ∧ valid r = true ∧ r.writer = w ∧ allowedKinds w AC_KIND = true ∧
      allowed w r.context = true ∧ classify b = .record r ∧
      abstractOf b =
        ⟨.recV1, asciiString w, some "assessment-commitment/1", asciiString r.context, true⟩ ∧
      Records.recordOk cfg (asciiString w) (abstractOf b) = true := by
  unfold recordRoute at h
  split at h
  · next r hp =>
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    obtain ⟨⟨hw, hkw⟩, hc⟩ := h
    have ha := abstractOf_of_parse hp
    rw [hw] at ha
    refine ⟨r, hp, parse_valid hp, hw, hkw, hc, classify_record_iff.2 hp, ha, ?_⟩
    have hkw' : cfg.kinds (asciiString w) "assessment-commitment/1" = true := by
      rw [← asciiString_AC_KIND, hkinds]; exact hkw
    have hc' : cfg.contexts (asciiString w) (asciiString r.context) = true := by
      rw [hctx]; exact hc
    simp only [ha, Records.recordOk, Records.kindOk, hk, hkw', hc', decide_true, Bool.and_self]
  · cases h

/-! ## The example entry (the record vector) -/

/-- The example entry of the format, as bytes. -/
def example_bytes : Bytes :=
  [114, 112, 108, 45, 114, 101, 99, 111, 114, 100, 47, 118, 49, 10, 107, 105, 110, 100, 32, 97,
   115, 115, 101, 115, 115, 109, 101, 110, 116, 45, 99, 111, 109, 109, 105, 116, 109, 101, 110,
   116, 47, 49, 10, 116, 105, 101, 114, 32, 112, 108, 97, 116, 102, 111, 114, 109, 45, 114, 101,
   99, 111, 114, 100, 101, 100, 10, 119, 114, 105, 116, 101, 114, 32, 112, 108, 97, 116, 102, 111,
   114, 109, 10, 99, 111, 110, 116, 101, 120, 116, 32, 115, 116, 97, 116, 105, 111, 110, 104, 111,
   117, 115, 101, 47, 105, 110, 99, 105, 100, 101, 110, 116, 45, 97, 115, 115, 101, 115, 115, 109,
   101, 110, 116, 115, 47, 112, 105, 108, 111, 116, 45, 49, 10, 105, 110, 99, 105, 100, 101, 110,
   116, 32, 104, 117, 103, 103, 105, 110, 103, 45, 102, 97, 99, 101, 10, 99, 111, 109, 109, 105,
   116, 109, 101, 110, 116, 45, 118, 101, 114, 115, 105, 111, 110, 32, 49, 10, 99, 111, 109, 109,
   105, 116, 109, 101, 110, 116, 32, 48, 102, 49, 101, 50, 100, 51, 99, 52, 98, 53, 97, 54, 57,
   55, 56, 56, 55, 57, 54, 97, 53, 98, 52, 99, 51, 100, 50, 101, 49, 102, 48, 48, 102, 49, 101,
   50, 100, 51, 99, 52, 98, 53, 97, 54, 57, 55, 56, 56, 55, 57, 54, 97, 53, 98, 52, 99, 51, 100,
   50, 101, 49, 102, 48, 10]

def example_record : Record :=
  ⟨
   [112, 108, 97, 116, 102, 111, 114, 109],
   [115, 116, 97, 116, 105, 111, 110, 104, 111, 117, 115, 101, 47, 105, 110, 99, 105, 100, 101,
    110, 116, 45, 97, 115, 115, 101, 115, 115, 109, 101, 110, 116, 115, 47, 112, 105, 108, 111,
    116, 45, 49],
   [104, 117, 103, 103, 105, 110, 103, 45, 102, 97, 99, 101],
   [0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0]⟩

#guard example_record.writer == "platform".toUTF8.toList &&
  example_record.context == "stationhouse/incident-assessments/pilot-1".toUTF8.toList &&
  example_record.incident == "hugging-face".toUTF8.toList
#guard example_bytes == (("rpl-record/v1\nkind assessment-commitment/1\ntier platform-recorded\n" ++
  "writer platform\ncontext stationhouse/incident-assessments/pilot-1\nincident hugging-face\n" ++
  "commitment-version 1\n" ++
  "commitment 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0\n").toUTF8.toList)

theorem example_valid : valid example_record = true := by decide +kernel
theorem example_encode : encode example_record = example_bytes := by decide +kernel
theorem example_parse : parse example_bytes = some example_record := by decide +kernel
theorem example_classify : classify example_bytes = .record example_record := by decide +kernel

end ProvenanceLedger.RecordFormat
