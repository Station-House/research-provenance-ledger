import ProvenanceLedger.RecordFormat

/-!
# Record conformance vectors

`lake exe record-vectors --check <file>` checks `crates/rpl-tlog/tests/vectors/record-v1.txt`,
which `crates/rpl-tlog/tests/v0_7_0.rs` (`record_test_vectors`) writes from `rpl-tlog`'s
`AssessmentCommitment::to_bytes`, against the Lean model (`ProvenanceLedger.RecordFormat`, O29).
For every vector it checks that

- the vector has exactly the keys `writer`, `context`, `incident`, `commitment` (hex), `entry`
  (hex) and `leaf_hash` (hex), each once, and the leaf hash is 32 bytes;
- the fields make a valid record (`valid`, `AssessmentCommitment::new`'s checks);
- the vector's entry bytes are the Lean `encode` of those fields;
- `parse` of the entry gives back the record, and `classify` reads it as that record.

So the Rust encoder and the Lean model agree byte for byte on every vector, and the Lean parser
and classifier accept what the Rust wrote. The leaf hash's value (`SHA-256(0x00 ‖ entry)`) is not
checked here (Lean core has no SHA-256); the Rust test checks it.

`lake exe record-vectors --check-classify <file>` checks
`crates/rpl-tlog/tests/vectors/record-classify-v1.txt`, rpl-tlog's classification vectors: for
every vector (exactly the keys `entry`, hex, and `class`, each once), the Lean `classify`
(`toClass`, forgetting the payload) gives the vector's class, one of `record`,
`unknown-version`, `unknown-kind`, `malformed`, `seal-record`, `seal-nudge` and `other`; and a
`record` vector's entry parses, and re-encodes to the same bytes. Leaf 0 is classified by index,
not by its bytes, so a byte string starting with a genesis format byte is `other` here.

In both files, lines starting with `#` are comments, and a vector is a block of `key: value` lines
starting with `vector: <name>`.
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

/-- The vector has exactly these keys, each once. -/
def checkKeys (v : Vector) (keys : List String) : Except String Unit := do
  for (k, _) in v.fields do
    unless keys.contains k do throw s!"vector {v.name}: unexpected key {k}"
  for k in keys do
    let n := (v.fields.filter (·.1 == k)).length
    if n == 0 then throw s!"vector {v.name}: no {k}"
    if n > 1 then throw s!"vector {v.name}: {k} given {n} times"

/-- Checks one vector against the model; its name, or an error. -/
def check (v : Vector) : Except String String := do
  checkKeys v ["writer", "context", "incident", "commitment", "entry", "leaf_hash"]
  let w := (← get v "writer").toUTF8.toList
  let c := (← get v "context").toUTF8.toList
  let i := (← get v "incident").toUTF8.toList
  let cm ← unhex (← get v "commitment")
  let entry ← unhex (← get v "entry")
  let lh ← unhex (← get v "leaf_hash")
  unless lh.length == 32 do
    throw s!"vector {v.name}: the leaf hash is {lh.length} bytes, not 32"
  let r : Record := ⟨w, c, i, cm⟩
  unless valid r do throw s!"vector {v.name}: the fields are not a valid record"
  unless encode r == entry do
    throw s!"vector {v.name}: the entry is not the Lean encoding of its fields"
  unless parse entry == some r do
    throw s!"vector {v.name}: the Lean parse doesn't give back the record"
  unless classify entry == .record r do
    throw s!"vector {v.name}: the Lean classify doesn't read the entry as the record"
  return v.name

/-- A class's name in the classification vectors. -/
def className : ProvenanceLedger.Records.Class → String
  | .genesis => "genesis"
  | .sealRecord => "seal-record"
  | .sealNudge => "seal-nudge"
  | .record => "record"
  | .unknownVersion => "unknown-version"
  | .unknownKind => "unknown-kind"
  | .malformed => "malformed"
  | .other => "other"

/-- The classes a classification vector may name (`genesis` is leaf 0's, by index: never a
byte string's). -/
def classNames : List String :=
  ["record", "unknown-version", "unknown-kind", "malformed", "seal-record", "seal-nudge", "other"]

/-- Checks one classification vector against the model; its name and class, or an error. -/
def checkClassify (v : Vector) : Except String (String × String) := do
  checkKeys v ["entry", "class"]
  let entry ← unhex (← get v "entry")
  let want ← get v "class"
  unless classNames.contains want do throw s!"vector {v.name}: unknown class {want}"
  let got := classify entry
  let name := className (toClass got)
  unless name == want do
    throw s!"vector {v.name}: the Lean classify gives {name}, the vector {want}"
  if want == "record" then
    match parse entry with
    | none => throw s!"vector {v.name}: a record the Lean parse refuses"
    | some r =>
      unless encode r == entry do
        throw s!"vector {v.name}: the Lean encoding of the parsed record differs from the entry"
      unless got == .record r do
        throw s!"vector {v.name}: the Lean classify doesn't read the entry as its parsed record"
  return (v.name, want)

end RecordVectors

open RecordVectors in
def main (args : List String) : IO UInt32 := do
  match args with
  | ["--check-classify", path] =>
    let contents ← IO.FS.readFile path
    match parseFile contents with
    | .error e => IO.eprintln s!"{path}: {e}"; return 1
    | .ok vs =>
      if vs.isEmpty then
        IO.eprintln s!"{path}: no vectors"
        return 1
      let mut bad := false
      let mut seen : List String := []
      for v in vs do
        match checkClassify v with
        | .ok (n, c) =>
          IO.println s!"ok: {n} ({c})"
          unless seen.contains c do seen := seen ++ [c]
        | .error e => IO.eprintln s!"FAIL: {e}"; bad := true
      if bad then return 1
      IO.println s!"{path}: {vs.length} classification vectors agree with the Lean model \
        (classes: {", ".intercalate seen})"
      return 0
  | ["--check", path] =>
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
  | _ =>
    IO.eprintln "usage: record-vectors --check <file> | --check-classify <file>"
    return 2
