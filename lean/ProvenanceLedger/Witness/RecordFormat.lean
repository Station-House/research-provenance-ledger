import ProvenanceLedger.RecordFormat
import ProvenanceLedger.Witness.Weaken

/-!
# Witnesses: the record encoding

Every hypothesis is needed (`drop_`), and every theorem's hypotheses hold together (`wit`), as in
the other witness modules. And the grammar's refusals, each kernel-checked on the example entry
with one defect: two spaces, uppercase hex, a leading zero in a version, `\r`, a missing final
newline, trailing bytes, reordered, duplicate and missing lines, a non-ASCII byte, an empty value,
an uppercase or overlong writer, a short commitment, bad context segments, another tier, a first
line that isn't a canonical version line (`rpl-record/v1\r`, `rpl-record/v01`, a bare
`rpl-record/`): each is refused by `parse` and classified as a malformed record. A well-formed
kind line naming an unknown kind, and a canonical version other than 1, are skipped, not
malformed. A hypothetical prefix `rpl-seal` would break the prefixes' disjointness
(`hypothetical_rpl_seal`).

`bytes!"…"` writes a string literal's UTF-8 as a byte-list literal at elaboration time, so the
terms the kernel checks hold no `String` (whose core functions depend on `Classical.choice`).
-/

namespace ProvenanceLedger.Witness

open ProvenanceLedger.RecordFormat

namespace RecordFormat

/-- `bytes!"…"`: the string literal's UTF-8, as a `List UInt8` literal. -/
syntax:max "bytes!" str : term

open Lean Elab Term in
elab_rules : term
  | `(bytes! $s:str) => do
    let bs := s.getString.toUTF8.toList
    let stx ← `([$(bs.toArray.map (fun b => Syntax.mkNumLit (toString b))),*])
    elabTerm stx (some (mkApp (mkConst ``List [Level.zero]) (mkConst ``UInt8)))

/-- Lines, each ended by `\n`. -/
def join (ls : List Bytes) : Bytes := ls.foldr (fun l acc => l ++ NL :: acc) []

def L0 : Bytes := bytes!"rpl-record/v1"
def L1 : Bytes := bytes!"kind assessment-commitment/1"
def L2 : Bytes := bytes!"tier platform-recorded"
def L3 : Bytes := bytes!"writer platform"
def L4 : Bytes := bytes!"context stationhouse/incident-assessments/pilot-1"
def L5 : Bytes := bytes!"incident hugging-face"
def L6 : Bytes := bytes!"commitment-version 1"
def L7 : Bytes :=
  bytes!"commitment 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

/-- The example entry's eight lines. -/
def exLines : List Bytes := [L0, L1, L2, L3, L4, L5, L6, L7]

theorem exLines_join : join exLines = example_bytes := by decide +kernel

/-- The example entry with line `i` replaced. -/
def withLine (i : Nat) (l : Bytes) : Bytes := join (exLines.set i l)

/-! ## The grammar's refusals -/

/-- A refusal: `parse` refuses it, and `classify` reads it as a malformed record. -/
def Refused (b : Bytes) : Prop := parse b = none ∧ classify b = .malformedRecord

instance (b : Bytes) : Decidable (Refused b) := inferInstanceAs (Decidable (_ ∧ _))

theorem rejects_two_spaces : Refused (withLine 3 bytes!"writer  platform") := by decide +kernel
theorem rejects_uppercase_hex : Refused (withLine 7
    bytes!"commitment 0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0") := by
  decide +kernel
theorem rejects_kind_leading_zero :
    Refused (withLine 1 bytes!"kind assessment-commitment/01") := by decide +kernel
theorem rejects_version_leading_zero :
    Refused (withLine 6 bytes!"commitment-version 01") := by decide +kernel
theorem rejects_crlf : Refused (withLine 3 bytes!"writer platform\r") := by decide +kernel
/-- Must fail: a `\r` after the magic (`rpl-record/v1\r\n`) is a malformed first line, not
another version. -/
theorem rejects_crlf_magic : Refused (withLine 0 bytes!"rpl-record/v1\r") := by decide +kernel
/-- Must fail: a leading zero in the record version (`rpl-record/v01\n`). -/
theorem rejects_magic_leading_zero : Refused (withLine 0 bytes!"rpl-record/v01") := by
  decide +kernel
/-- Must fail: other malformed first lines (no `v`, an empty version, ten digits, no newline). -/
theorem rejects_bad_magic :
    Refused (withLine 0 bytes!"rpl-record/x1") ∧ Refused (withLine 0 bytes!"rpl-record/v") ∧
    Refused (withLine 0 bytes!"rpl-record/v1000000000") ∧ Refused bytes!"rpl-record/v2" ∧
    Refused bytes!"rpl-record/" := by decide +kernel
theorem rejects_no_final_newline : Refused example_bytes.dropLast := by decide +kernel
theorem rejects_trailing_bytes : Refused (example_bytes ++ bytes!"x") := by decide +kernel
theorem rejects_trailing_line : Refused (example_bytes ++ bytes!"extra x\n") := by decide +kernel
theorem rejects_reordered : Refused (join [L0, L2, L1, L3, L4, L5, L6, L7]) := by decide +kernel
theorem rejects_duplicate : Refused (join [L0, L1, L2, L3, L3, L4, L5, L6, L7]) := by
  decide +kernel
theorem rejects_missing : Refused (join (exLines.eraseIdx 5)) := by decide +kernel
theorem rejects_non_ascii : Refused (withLine 5 bytes!"incident hugging-facé") := by
  decide +kernel
theorem rejects_empty_value : Refused (withLine 5 bytes!"incident ") := by decide +kernel
theorem rejects_uppercase_writer : Refused (withLine 3 bytes!"writer Platform") := by
  decide +kernel
theorem rejects_long_writer :
    Refused (withLine 3 bytes!"writer abcdefghijklmnopqrstuvwxyzabcdefg") := by decide +kernel
theorem rejects_short_commitment : Refused (withLine 7
    bytes!"commitment 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f") := by
  decide +kernel
theorem rejects_empty_segment : Refused (withLine 4 bytes!"context a//b") := by decide +kernel
theorem rejects_segment_dash : Refused (withLine 4 bytes!"context -a/b") := by decide +kernel
theorem rejects_segment_dot : Refused (withLine 4 bytes!"context a./b") := by decide +kernel
theorem rejects_other_tier : Refused (withLine 2 bytes!"tier self-reported") := by decide +kernel

/-- The longest valid writer (32 bytes) and context segments with inner `.` and `-` parse. -/
theorem accepts_edges : (parse (join
    ((exLines.set 3 bytes!"writer abcdefghijklmnopqrstuvwxyzabcdef").set
    4 bytes!"context a/b.c-d/0"))).isSome = true := by decide +kernel

/-- The length bounds: a 128-byte context and a 100-byte incident parse; one byte more doesn't.
A digit may start an incident (`0day`), and a one-byte segment is a segment. -/
theorem length_edges :
    (parse (withLine 4 (bytes!"context " ++ List.replicate 128 97))).isSome = true ∧
    Refused (withLine 4 (bytes!"context " ++ List.replicate 129 97)) ∧
    (parse (withLine 5 (bytes!"incident " ++ List.replicate 100 48))).isSome = true ∧
    Refused (withLine 5 (bytes!"incident " ++ List.replicate 101 48)) ∧
    (parse (join ((exLines.set 5 bytes!"incident 0day").set 4 bytes!"context a/0"))).isSome =
      true := by
  decide +kernel

/-! ## Forward compatibility and the other classes -/

theorem unknown_kind :
    classify (withLine 1 bytes!"kind future-kind/1") = .unknownRecordKind bytes!"future-kind/1" := by
  decide +kernel
/-- Another canonical version, with any body (even none), is skipped: up to nine digits. -/
theorem unknown_version : classify (withLine 0 bytes!"rpl-record/v2") = .unknownRecordVersion ∧
    classify bytes!"rpl-record/v999999999\n" = .unknownRecordVersion ∧
    classify bytes!"rpl-record/v10\nanything" = .unknownRecordVersion := by
  decide +kernel
theorem seal_record_class : classify bytes!"rpl-seal-record/v1\nx\n" = .sealRecord := by
  decide +kernel
theorem seal_nudge_class : classify bytes!"rpl-seal-nudge/v1\n5\n" = .sealNudge := by
  decide +kernel
theorem opaque_class : classify bytes!"hello\n" = .other := by decide +kernel
theorem genesis_byte_class : classify (3 :: example_bytes) = .other := by decide +kernel
theorem empty_class : classify [] = .other := by decide +kernel

/-! ## `rpl-tlog`'s classification table

The inputs of `crates/rpl-tlog/tests/v0_7_0.rs`'s `every_refusal` (its version, kind and
whole-entry sections) and `classification` tests, with the class the Rust asserts for each
(`MalformedVersion` and every other parse error are `malformedRecord`; `NotARecord` is `other`,
or `sealRecord` for a seal record): the Lean `classify` gives the same class on every one. -/

/-- The class the Rust test asserts. -/
inductive Want
  | other
  | sealRecord
  | sealNudge
  | record
  | unknownVersion
  | unknownKind (k : Bytes)
  | malformed
deriving DecidableEq

def agrees : EntryClass → Want → Bool
  | .other, .other | .sealRecord, .sealRecord | .sealNudge, .sealNudge => true
  | .record _, .record | .unknownRecordVersion, .unknownVersion | .malformedRecord, .malformed => true
  | .unknownRecordKind k, .unknownKind k' => decide (k = k')
  | _, _ => false

/-- The example with every `\n` as `\r\n`. -/
def crlf (b : Bytes) : Bytes := b.flatMap fun x => if x = NL then [13, NL] else [x]

def rustTable : List (Bytes × Want) :=
  [ -- every_refusal: the magic and the version
    ([], .other), (bytes!"hello", .other), (bytes!"rpl-seal-record/v1\n", .sealRecord),
    (bytes!"rpl-record", .other), (bytes!" " ++ example_bytes, .other),
    (bytes!"rpl-record/", .malformed),
    (bytes!"rpl-record/v2\nkind a/1\n", .unknownVersion),
    (bytes!"rpl-record/v10\n", .unknownVersion),
    (bytes!"rpl-record/v999999999\n" ++ [0xff], .unknownVersion),
    (bytes!"rpl-record/V1\n", .malformed), (bytes!"rpl-record/v01\n", .malformed),
    (bytes!"rpl-record/v0\n", .malformed), (bytes!"rpl-record/v1000000000\n", .malformed),
    (bytes!"rpl-record/vX\n", .malformed), (bytes!"rpl-record/v\n", .malformed),
    (bytes!"rpl-record/\n", .malformed), (bytes!"rpl-record/v+2\n", .malformed),
    (bytes!"rpl-record/v-2\n", .malformed), (bytes!"rpl-record/ v2\n", .malformed),
    (bytes!"rpl-record/v2 \n", .malformed), (bytes!"rpl-record/v2\r\n", .malformed),
    (bytes!"rpl-record/v1x\n", .malformed), (bytes!"rpl-record/v1", .malformed),
    (bytes!"rpl-record/v2", .malformed), (bytes!"rpl-record/v1\r\n", .malformed),
    -- every_refusal: the kind line
    (RECORD_MAGIC, .malformed),
    (bytes!"rpl-record/v1\nkind assessment-commitment/1", .malformed),
    (join (exLines.eraseIdx 1), .malformed),
    (withLine 1 bytes!"kindassessment-commitment/1", .malformed),
    (withLine 1 bytes!"Kind assessment-commitment/1", .malformed),
    (withLine 1 bytes!"kind  assessment-commitment/1", .malformed),
    (withLine 1 bytes!"kind assessment-commitment/1 ", .malformed),
    (withLine 1 bytes!"kind assessment-commitment/1\r", .malformed),
    (withLine 1 bytes!"kind assessment-commitment/01", .malformed),
    (withLine 1 bytes!"kind Assessment-commitment/1", .malformed),
    (withLine 1 bytes!"kind ", .malformed),
    (withLine 1 bytes!"kind assessment-commitmént/1", .malformed),
    (withLine 1 bytes!"kind assessment-commitment/2",
      .unknownKind bytes!"assessment-commitment/2"),
    (bytes!"rpl-record/v1\nkind future-kind/7\n", .unknownKind bytes!"future-kind/7"),
    -- every_refusal: whole-entry rules
    (example_bytes ++ List.replicate MAX_RECORD_LEN 120, .malformed),
    (crlf example_bytes, .malformed),
    (withLine 5 bytes!"incident hugging-face\r", .malformed),
    (example_bytes ++ [13], .malformed),
    (withLine 5 bytes!"incident hugging-fäce", .malformed),
    (example_bytes ++ [0x80], .malformed),
    (example_bytes.dropLast, .malformed),
    -- classification
    (bytes!"rpl-seal-record/v9\nanything", .sealRecord),
    (bytes!"rpl-seal-nudge/v1\n7\n", .sealNudge), (bytes!"rpl-seal-nudge/", .sealNudge),
    ([0x02, 114, 112, 108], .other), (bytes!"entry 1", .other),
    (bytes!"rpl-recordx/v1\n", .other), (bytes!"RPL-RECORD/v1\n", .other),
    (bytes!" rpl-record/v1\n", .other), (bytes!"rpl-seal-record", .other),
    (bytes!"rpl-seal-nudge", .other), (bytes!"rpl-seal/v1\n", .other),
    (bytes!"rpl-record/v1\r\nkind assessment-commitment/1\n", .malformed),
    (bytes!"rpl-record/v2\nanything at all " ++ [0xff], .unknownVersion),
    (bytes!"rpl-record/v1\nkind future-kind/3\nwhatever " ++ [0xff] ++ bytes!"\r\n",
      .unknownKind bytes!"future-kind/3"),
    (bytes!"rpl-record/v1\nkind later/1\n" ++ List.replicate 4000 120,
      .unknownKind bytes!"later/1"),
    (bytes!"rpl-record/v1\nkind Bad/1\n", .malformed),
    (bytes!"rpl-record/v1\nkind assessment-commitment/1\n", .malformed),
    (example_bytes, .record) ]

/-- **The Lean `classify` agrees with `rpl-tlog`'s on every case of its tests.** -/
theorem rust_classification_table :
    rustTable.all (fun (b, w) => agrees (classify b) w) = true := by decide +kernel

#guard rustTable.length == 64

/-! ## Prefixes -/

/-- A hypothetical prefix `rpl-seal` would be a prefix of both seal prefixes: no longer disjoint. -/
def RPL_SEAL : Bytes := bytes!"rpl-seal"

theorem hypothetical_rpl_seal : startsWith RPL_SEAL SEAL_RECORD_PREFIX = true ∧
    startsWith RPL_SEAL SEAL_NUDGE_PREFIX = true ∧
    ¬ ∀ b, ¬ (startsWith RPL_SEAL b = true ∧ startsWith SEAL_RECORD_PREFIX b = true) := by
  refine ⟨by decide, by decide, fun h => h SEAL_RECORD_PREFIX ⟨by decide, by decide⟩⟩

/-- `startsWith_disjoint` on a seal record and on a record. -/
theorem startsWith_disjoint.wit :
    startsWith SEAL_RECORD_PREFIX bytes!"rpl-seal-record/v1\n" = true ∧
    startsWith RECORD_PREFIX example_bytes = true :=
  ⟨by decide, by decide +kernel⟩

/-! ## `wit` and `drop_` -/

def recInvalid : Record := { example_record with writer := [] }

theorem hex_pair.wit : hexDigit ((hexVal 0x61 <<< 4 ||| hexVal 0x30) >>> 4) = 0x61 :=
  (hex_pair 0x61 0x30 (by decide) (by decide)).1

theorem hex_pair.drop_ha : ¬ weaken% hex_pair ha := by
  intro h; have := (h 0x41 0x30 (by decide)).1; revert this; decide

theorem hex_pair.drop_hb : ¬ weaken% hex_pair hb := by
  intro h; have := (h 0x30 0x41 (by decide)).2; revert this; decide

theorem hexEncode_hexDecode.wit : hexEncode (hexDecode bytes!"0fa1") = bytes!"0fa1" :=
  hexEncode_hexDecode 2 _ rfl (by decide)

theorem hexEncode_hexDecode.drop_h : ¬ weaken% hexEncode_hexDecode 3 := by
  intro h; have := h 0 bytes!"a" (by decide); revert this; decide

theorem hexEncode_hexDecode.drop_hall : ¬ weaken% hexEncode_hexDecode 4 := by
  intro h; have := h 1 bytes!"AA" rfl; revert this; decide

theorem not_mem_of_all.wit : NL ∉ bytes!"ab" := not_mem_of_all (p := isLower) (by decide) rfl

theorem not_mem_of_all.drop_h : ¬ weaken% not_mem_of_all h := by
  intro h; exact h (p := isLower) (v := [NL]) (x := NL) rfl List.mem_cons_self

theorem not_mem_of_all.drop_hx : ¬ weaken% not_mem_of_all hx := by
  intro h; exact h (p := fun _ => true) (v := [NL]) (x := NL) rfl List.mem_cons_self

theorem field_append.wit :
    field WRITER validWriter (WRITER ++ (bytes!"platform" ++ NL :: [])) =
      some (bytes!"platform", []) :=
  field_append (validWriter_nl (by decide)) (by decide)

/-- A value holding `\n`: the line ends there. -/
theorem field_append.drop_hn : ¬ weaken% field_append hn := by
  intro h
  have := h (name := []) (v := [NL]) (r := []) (ok := fun _ => true) rfl
  revert this; decide

theorem field_append.drop_hok : ¬ weaken% field_append hok := by
  intro h
  have := h (name := []) (v := []) (r := []) (ok := fun _ => false) List.not_mem_nil
  revert this; decide

theorem validWriter_nl.wit : NL ∉ bytes!"platform" := validWriter_nl (by decide)
theorem validContext_nl.wit : NL ∉ bytes!"a/b.c-d/0" := validContext_nl (by decide)
theorem validIncident_nl.wit : NL ∉ bytes!"hugging-face" := validIncident_nl (by decide)
theorem validHex64_nl.wit : NL ∉ hexEncode example_record.commitment :=
  validHex64_nl (by decide +kernel)

theorem validWriter_nl.drop_h : ¬ weaken% validWriter_nl h := by
  intro h; exact h (v := [NL]) List.mem_cons_self
theorem validContext_nl.drop_h : ¬ weaken% validContext_nl h := by
  intro h; exact h (v := [NL]) List.mem_cons_self
theorem validIncident_nl.drop_h : ¬ weaken% validIncident_nl h := by
  intro h; exact h (v := [NL]) List.mem_cons_self
theorem validHex64_nl.drop_h : ¬ weaken% validHex64_nl h := by
  intro h; exact h (v := [NL]) List.mem_cons_self

theorem parseBody_eq_some.wit : validWriter example_record.writer = true := by
  obtain ⟨_, _, hw, _⟩ := parseBody_eq_some (b := example_bytes) (r := example_record)
    (by decide +kernel)
  exact hw

theorem parseBody_eq_some.drop_h : ¬ weaken% parseBody_eq_some h := by
  intro h
  obtain ⟨_, _, hw, _⟩ := h (b := []) (r := recInvalid)
  revert hw; decide

theorem parse_valid.wit : valid example_record = true := parse_valid example_parse

theorem parse_valid.drop_h : ¬ weaken% parse_valid h := by
  intro h; have := h (b := []) (r := recInvalid); revert this; decide

theorem parse_canonical.wit : encode example_record = example_bytes :=
  parse_canonical example_parse

theorem parse_canonical.drop_h : ¬ weaken% parse_canonical h := by
  intro h; have := h (b := []) (r := example_record); revert this; decide +kernel

theorem encode_length.wit : (encode example_record).length ≤ 450 := encode_length example_valid

/-- A writer of 500 bytes. -/
theorem encode_length.drop_hv : ¬ weaken% encode_length hv := by
  intro h
  have := h (r := { example_record with writer := List.replicate 500 97 })
  revert this; decide +kernel

theorem parse_encode.wit : parse (encode example_record) = some example_record :=
  parse_encode example_valid

theorem parse_encode.drop_hv : ¬ weaken% parse_encode hv := by
  intro h; have := h (r := recInvalid); revert this; decide +kernel

theorem encode_injective.wit : example_record = example_record :=
  encode_injective example_valid rfl

theorem encode_injective.drop_he : ¬ weaken% encode_injective he := by
  intro h
  have := h (r₁ := example_record) (r₂ := { example_record with incident := bytes!"other" })
    example_valid
  revert this; decide

/-- Without validity, two records encode alike: a writer holding `\ncontext b` and a context
holding it. (One valid record is enough: its encoding has exactly eight `\n` bytes, so the other
record's fields hold none.) -/
theorem encode_injective.drop_h₁ : ¬ weaken% encode_injective h₁ := by
  intro h
  have := h (r₁ := ⟨bytes!"a\ncontext b", bytes!"c", bytes!"i", example_record.commitment⟩)
    (r₂ := ⟨bytes!"a", bytes!"b\ncontext c", bytes!"i", example_record.commitment⟩)
    (by decide +kernel)
  revert this; decide

theorem line_eq.wit : bytes!"ab" = bytes!"ab" ∧ bytes!"c" = bytes!"c" :=
  line_eq (validWriter_nl (by decide)) (validWriter_nl (by decide)) rfl

/-- `a` holding `\n`: `[\n] ++ \n :: []` is `[] ++ \n :: [\n]`. -/
theorem line_eq.drop_ha : ¬ weaken% line_eq ha := by
  intro h; have := h (a := [NL]) (b := []) (x := []) (y := [NL]) List.not_mem_nil rfl
  revert this; decide

theorem line_eq.drop_hb : ¬ weaken% line_eq hb := by
  intro h; have := h (a := []) (b := [NL]) (x := [NL]) (y := []) List.not_mem_nil rfl
  revert this; decide

theorem line_eq.drop_h : ¬ weaken% line_eq h := by
  intro h
  have := h (a := []) (b := [1]) (x := []) (y := []) List.not_mem_nil
    (not_mem_of_all (p := fun x => decide (x = 1)) (by decide) (by decide))
  revert this; decide

theorem prefix_of_common.wit : startsWith RECORD_PREFIX RECORD_MAGIC = true :=
  prefix_of_common (r := bytes!"v1\n") (s := []) (by decide) (by decide)

theorem prefix_of_common.drop_h : ¬ weaken% prefix_of_common h := by
  intro h; have := h (p := bytes!"a") (q := bytes!"b") (r := []) (s := []) (by decide)
  revert this; decide

theorem prefix_of_common.drop_hl : ¬ weaken% prefix_of_common hl := by
  intro h; have := h (p := bytes!"ab") (q := bytes!"a") (r := []) (s := bytes!"b") (by decide)
  revert this; decide

theorem startsWith_append.wit : startsWith RECORD_PREFIX (RECORD_MAGIC ++ bytes!"x") = true :=
  startsWith_append (by decide)

theorem startsWith_append.drop_h : ¬ weaken% startsWith_append h := by
  intro h; have := h (p := bytes!"a") (q := bytes!"b") (r := []); revert this; decide

theorem classify_encode.wit : classify (encode example_record) = .record example_record :=
  classify_encode example_valid

theorem classify_encode.drop_hv : ¬ weaken% classify_encode hv := by
  intro h; have := h (r := recInvalid); revert this; decide +kernel

theorem classify_genesisFmt.wit : classify (3 :: example_bytes) = .other :=
  classify_genesisFmt rfl

theorem classify_genesisFmt.drop_h : ¬ weaken% classify_genesisFmt h := by
  intro h; have := h (b := example_bytes); revert this; decide +kernel

theorem classify_record_iff.wit : classify example_bytes = .record example_record :=
  classify_record_iff.2 example_parse

/-- A configuration whose build knows exactly `assessment-commitment/1`, with the example's
writer and context allowlisted (`platform`, `stationhouse/incident-assessments/pilot-1`). -/
def exampleCfg : Records.Config where
  submitSet := false
  writers w := decide (w = "platform")
  known k := decide (k = "assessment-commitment/1")
  kinds w k := decide (w = "platform") && decide (k = "assessment-commitment/1")
  contexts w c := decide (w = "platform") && decide (c = "stationhouse/incident-assessments/pilot-1")
  leaked _ := false

/-- `exampleCfg`'s allowlists, on bytes. -/
def exKinds (w k : Bytes) : Bool := exampleCfg.kinds (asciiString w) (asciiString k)
def exContexts (w c : Bytes) : Bool := exampleCfg.contexts (asciiString w) (asciiString c)

/-- `exampleCfg` with one field replaced: what the `drop_` counterexamples use. -/
def cfgWith (known : String → Bool) (kinds contexts : String → String → Bool) : Records.Config :=
  { exampleCfg with known, kinds, contexts }

theorem classify_abstract.wit : Records.classify exampleCfg (abstractOf example_bytes) = .record := by
  rw [← classify_abstract (fun _ => rfl), example_classify]; rfl

/-- A build that knows no kind reads the example as an unknown kind. -/
theorem classify_abstract.drop_hk : ¬ weaken% classify_abstract hk := by
  intro h
  have := h (cfg := cfgWith (fun _ => false) exampleCfg.kinds exampleCfg.contexts) example_bytes
  rw [example_classify] at this
  revert this; decide +kernel

theorem isRecordPrefix_headOf.wit :
    Records.isRecordPrefix (headOf example_bytes) = true ∧
      Records.isRecordPrefix (headOf bytes!"rpl-seal-record/v1\n") = false := by
  rw [isRecordPrefix_headOf, isRecordPrefix_headOf]; exact ⟨by decide +kernel, by decide⟩

theorem entryRoute_iff.wit : entryRoute example_bytes = false := by
  rw [entryRoute_iff]; decide +kernel

theorem abstractOf_of_parse.wit : (abstractOf example_bytes).head = .recV1 := by
  rw [abstractOf_of_parse example_parse]

theorem abstractOf_of_parse.drop_hp : ¬ weaken% abstractOf_of_parse hp := by
  intro h
  have := congrArg Records.Entry.head (h (b := []) (r := example_record))
  revert this; decide

/-- The platform's record, through `/add-record` for the platform under `exampleCfg`: it passes
the model's `recordOk`. -/
theorem recordRoute_sound.wit :
    Records.recordOk exampleCfg (asciiString bytes!"platform") (abstractOf example_bytes) = true := by
  obtain ⟨_, _, _, _, _, _, _, _, hok⟩ := recordRoute_sound (cfg := exampleCfg)
    (allowedKinds := exKinds) (allowed := exContexts) (w := bytes!"platform") (b := example_bytes)
    (fun _ => rfl) (fun _ _ => rfl) (fun _ _ => rfl) (by decide +kernel)
  exact hok

/-- A build that doesn't know the kind: the route (on bytes) still accepts, `recordOk` refuses. -/
theorem recordRoute_sound.drop_hk : ¬ weaken% recordRoute_sound hk := by
  intro h
  obtain ⟨_, _, _, _, _, _, _, ha, hok⟩ :=
    h (cfg := cfgWith (fun _ => false) exampleCfg.kinds exampleCfg.contexts)
      (allowedKinds := exKinds) (allowed := exContexts) (w := bytes!"platform")
      (b := example_bytes) (fun _ _ => rfl) (fun _ _ => rfl) (by decide +kernel)
  rw [ha] at hok; simp [Records.recordOk, Records.kindOk, cfgWith] at hok

/-- A model whose kinds allowlist disagrees with the route's. -/
theorem recordRoute_sound.drop_hkinds : ¬ weaken% recordRoute_sound hkinds := by
  intro h
  obtain ⟨_, _, _, _, _, _, _, ha, hok⟩ :=
    h (cfg := cfgWith exampleCfg.known (fun _ _ => false) exampleCfg.contexts)
      (allowedKinds := exKinds) (allowed := exContexts) (w := bytes!"platform")
      (b := example_bytes) (fun _ => rfl) (fun _ _ => rfl) (by decide +kernel)
  rw [ha] at hok; simp [Records.recordOk, Records.kindOk, cfgWith] at hok

/-- A model whose contexts allowlist disagrees with the route's. -/
theorem recordRoute_sound.drop_hctx : ¬ weaken% recordRoute_sound hctx := by
  intro h
  obtain ⟨_, _, _, _, _, _, _, ha, hok⟩ :=
    h (cfg := cfgWith exampleCfg.known exampleCfg.kinds (fun _ _ => false))
      (allowedKinds := exKinds) (allowed := exContexts) (w := bytes!"platform")
      (b := example_bytes) (fun _ => rfl) (fun _ _ => rfl) (by decide +kernel)
  rw [ha] at hok; simp [Records.recordOk, Records.kindOk, cfgWith] at hok

theorem recordRoute_sound.drop_h : ¬ weaken% recordRoute_sound h := by
  intro h
  obtain ⟨r, hp, _⟩ := h (cfg := exampleCfg) (allowedKinds := exKinds) (allowed := exContexts)
    (w := []) (b := []) (fun _ => rfl) (fun _ _ => rfl) (fun _ _ => rfl)
  have : parse [] = none := by decide
  rw [this] at hp; cases hp

/-- `/add-record` for another writer refuses the example (it names `platform`), and so does the
platform's route if its kinds allowlist lacks `assessment-commitment/1`. -/
theorem recordRoute_other_writer :
    recordRoute (fun _ _ => true) (fun _ _ => true) bytes!"lab" example_bytes = false ∧
      recordRoute (fun _ _ => false) (fun _ _ => true) bytes!"platform" example_bytes = false := by
  decide +kernel

end RecordFormat

end ProvenanceLedger.Witness
