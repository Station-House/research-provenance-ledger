import ProvenanceLedger.RecordFormat

/-!
# Record conformance vectors

`lake exe record-vectors --check <file>` checks `crates/rpl-tlog/tests/vectors/record-v1.txt`,
which `crates/rpl-tlog/tests/v0_7_0.rs` (`record_test_vectors`) writes from `rpl-tlog`'s
`AssessmentCommitment::to_bytes`, against the Lean model (`ProvenanceLedger.RecordFormat`, O29).
For every vector it checks that

- the fields make a valid record (`valid`, `AssessmentCommitment::new`'s checks);
- the vector's entry bytes are the Lean `encode` of those fields;
- `parse` of the entry gives back the record, and `classify` reads it as that record.

So the Rust encoder and the Lean model agree byte for byte on every vector, and the Lean parser
and classifier accept what the Rust wrote. The file's `leaf_hash` (`SHA-256(0x00 ‖ entry)`) is
not checked here (Lean core has no SHA-256); the Rust test checks it.

`lake exe record-vectors --check-classify <file>` checks
`crates/rpl-tlog/tests/vectors/record-classify-v1.txt` (vectors `vector`, `entry` (hex),
`class`: `record`, `unknown-version`, `unknown-kind`, `malformed`, `seal-record`, `seal-nudge`
or `other`, as `rpl_tlog::record::classify` gives them for an entry other than leaf 0): the Lean
`classify` gives every entry the same class, and every `record` entry re-encodes to itself.

In both files lines starting with `#` are comments, and a vector is a block of `key: value` lines
starting with `vector: <name>`: in `record-v1.txt` with exactly the keys `writer`, `context`,
`incident`, `commitment` (hex), `entry` (hex) and `leaf_hash` (hex), and in
`record-classify-v1.txt` with exactly `entry` and `class`, each once.
-/

open ProvenanceLedger.RecordFormat

namespace RecordVectors

def hexNibble (c : Char) : Option UInt8 :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat).toUInt8
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10).toUInt8
  else none

/-- Lowercase hex to bytes. -/
def unhex (s : String) : Except String Bytes :=
  let rec go : List Char → Except String Bytes
    | [] => .ok []
    | [_] => .error s!"odd-length hex: {s}"
    | a :: b :: rest =>
      match hexNibble a, hexNibble b with
      | some x, some y => do return ((x <<< 4) ||| y) :: (← go rest)
      | _, _ => .error s!"not lowercase hex: {s}"
  go s.toList

/-- A vector: its name and its `key: value` lines. -/
structure Vector where
  name : String
  fields : List (String × String)

/-- The file's vectors. -/
def parseFile (contents : String) : Except String (List Vector) := do
  let mut out : Array Vector := #[]
  let mut cur : Option Vector := none
  for line in contents.splitOn "\n" do
    if line.startsWith "#" || line.isEmpty then continue
    let parts := line.splitOn ": "
    let some k := parts.head? | throw s!"bad line: {line}"
    let v := ": ".intercalate parts.tail
    if parts.length < 2 then throw s!"bad line: {line}"
    if k == "vector" then
      if let some c := cur then out := out.push c
      cur := some ⟨v, []⟩
    else
      match cur with
      | none => throw s!"a field before the first vector: {line}"
      | some c => cur := some { c with fields := c.fields ++ [(k, v)] }
  if let some c := cur then out := out.push c
  return out.toList

def get (v : Vector) (k : String) : Except String String :=
  match v.fields.lookup k with
  | some x => .ok x
  | none => .error s!"vector {v.name}: no {k}"

/-- Checks one vector against the model; its name, or an error. The vector must have exactly the
keys `writer`, `context`, `incident`, `commitment`, `entry` and `leaf_hash`, each once, and a
32-byte leaf hash (its value, `SHA-256(0x00 ‖ entry)`, is the Rust test's). -/
def check (v : Vector) : Except String String := do
  let keys := ["writer", "context", "incident", "commitment", "entry", "leaf_hash"]
  unless v.fields.length == keys.length &&
      keys.all (fun k => (v.fields.filter (·.1 == k)).length == 1) do
    throw s!"vector {v.name}: the keys must be exactly {keys}, each once"
  let w := (← get v "writer").toUTF8.toList
  let c := (← get v "context").toUTF8.toList
  let i := (← get v "incident").toUTF8.toList
  let cm ← unhex (← get v "commitment")
  let entry ← unhex (← get v "entry")
  unless (← unhex (← get v "leaf_hash")).length == 32 do
    throw s!"vector {v.name}: the leaf hash is not 32 bytes"
  let r : Record := ⟨w, c, i, cm⟩
  unless valid r do throw s!"vector {v.name}: the fields are not a valid record"
  unless encode r == entry do
    throw s!"vector {v.name}: the entry is not the Lean encoding of its fields"
  unless parse entry == some r do
    throw s!"vector {v.name}: the Lean parse doesn't give back the record"
  unless classify entry == .record r do
    throw s!"vector {v.name}: the Lean classify doesn't read the entry as the record"
  return v.name

/-- The class's name in the classification vectors. -/
def className : EntryClass → String
  | .record _ => "record"
  | .unknownRecordVersion => "unknown-version"
  | .unknownRecordKind _ => "unknown-kind"
  | .malformedRecord => "malformed"
  | .sealRecord => "seal-record"
  | .sealNudge => "seal-nudge"
  | .other => "other"

/-- Checks one classification vector; its name, or an error. -/
def checkClass (v : Vector) : Except String String := do
  let keys := ["entry", "class"]
  unless v.fields.length == keys.length &&
      keys.all (fun k => (v.fields.filter (·.1 == k)).length == 1) do
    throw s!"vector {v.name}: the keys must be exactly {keys}, each once"
  let entry ← unhex (← get v "entry")
  let want ← get v "class"
  unless ["record", "unknown-version", "unknown-kind", "malformed", "seal-record", "seal-nudge",
      "other"].contains want do
    throw s!"vector {v.name}: unknown class {want}"
  let got := classify entry
  unless className got == want do
    throw s!"vector {v.name}: rpl-tlog says {want}, the Lean classify {className got}"
  if let .record r := got then
    unless encode r == entry do throw s!"vector {v.name}: the record doesn't re-encode to itself"
  return v.name

/-- Runs `check` over a file's vectors. -/
def run (path : String) (check : Vector → Except String String) : IO UInt32 := do
  let contents ← IO.FS.readFile path
  match parseFile contents with
  | .error e => IO.eprintln s!"{path}: {e}"; return 1
  | .ok vs =>
    if vs.isEmpty then
      IO.eprintln s!"{path}: no vectors"
      return 1
    let mut bad := false
    for v in vs do
      match check v with
      | .ok n => IO.println s!"ok: {n}"
      | .error e => IO.eprintln s!"FAIL: {e}"; bad := true
    if bad then return 1
    IO.println s!"{path}: {vs.length} vectors agree with the Lean model"
    return 0

end RecordVectors

open RecordVectors in
def main (args : List String) : IO UInt32 := do
  match args with
  | ["--check", path] => run path check
  | ["--check-classify", path] => run path checkClass
  | _ =>
    IO.eprintln "usage: record-vectors (--check | --check-classify) <file>"
    return 2
