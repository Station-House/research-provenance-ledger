import ProvenanceLedger.Merkle

/-!
# Merkle conformance vectors

`lake exe merkle-vectors <file>` writes, and `lake exe merkle-vectors --check <file>` checks, the
vectors that `crates/rpl-tlog/tests/merkle_vectors.rs` runs `tlog_core` against. Every verdict
and every proof in them is computed by `Merkle.lean`'s port, on the free hash model (no
collisions); the Rust test computes the same cases with SHA-256 (`record_hash`, `node_hash`).

A history is a string of digits, one entry each (`-` is the empty history); the leaf hash of
entry `d` is `record_hash([d])`. A proof element or hash is a term in prefix notation: `E` (the
empty-tree hash), `L<d>` (a leaf hash), `N <left> <right>` (a node hash). Lines:

- `GC n m D k t₁ … t_k`: RFC 6962's consistency proof from `m` to `D` (`n = |D|`), as Azul's
  `consistency_proof(n, m, _)` builds it;
- `GI n i D k t₁ … t_k`: the audit path of index `i` in `D`, as `inclusion_proof(n, i, _)`
  builds it;
- `C n' m D Dr Do mut v`: `verify_consistency_proof(mut(proof), n', MTH(Dr), m,
  MTH(Do[0:m]))` returns `v` (`1` accepted, `0` rejected), where `proof` is the `GC` proof
  from `m` to `D`;
- `I n' i j D Dr d mut v`: `verify_inclusion_proof(mut(proof), n', MTH(Dr), i, leaf)` returns
  `v`, where `proof` is the `GI` path of `j` in `D` and `leaf` is the leaf hash of entry `d`
  (`E`: the empty hash).

`mut` is `id`; `dl` / `df` (drop the last / first element); `ap` / `pp` (append / prepend
`L7`); `rv` (reverse); `sw` (swap the first two); `l<k>` / `e<k>` (set element `k` to `L9` /
`E`); `nil` (the empty proof).

The cases: every history in `{0, 1}^n` for `n ≤ 6` for the builders; every pair of histories of
one length in `{0, 1}^n` for `n ≤ 4`, honest proofs, for the verifiers; and for `n ≤ 6`, four
histories per length, every mutation class, and tree sizes `n − 1`, `n`, `n + 1`.
-/

open ProvenanceLedger.Merkle

namespace MerkleVectors

abbrev F := Term.model Nat

def enc : Term Nat → String
  | .empty => "E"
  | .leaf a => s!"L{a}"
  | .node l r => s!"N {enc l} {enc r}"

def encProof (p : List (Term Nat)) : String :=
  s!"{p.length}" ++ String.join (p.map (" " ++ enc ·))

def encHist (D : List Nat) : String :=
  if D.isEmpty then "-" else String.join (D.map toString)

/-- Every history of length `n` over `{0, 1}`. -/
def hists : Nat → List (List Nat)
  | 0 => [[]]
  | n + 1 => (hists n).flatMap fun h => [0 :: h, 1 :: h]

/-- Four histories of length `n`. -/
def sample (n : Nat) : List (List Nat) :=
  [List.replicate n 0, (List.range n).map (· % 2), List.range n,
    (List.range n).map fun i => (i * 7 + 3) % 5]

def mutations (p : List (Term Nat)) : List (String × List (Term Nat)) :=
  [("id", p), ("dl", p.dropLast), ("df", p.drop 1), ("ap", p ++ [.leaf 7]),
    ("pp", .leaf 7 :: p), ("rv", p.reverse), ("nil", [])] ++
  (match p with | a :: b :: r => [("sw", b :: a :: r)] | _ => []) ++
  (List.range p.length).flatMap fun k => [(s!"l{k}", p.set k (.leaf 9)), (s!"e{k}", p.set k .empty)]

def bit (b : Bool) : String := if b then "1" else "0"

def consLine (n' m : Nat) (D Dr Do : List Nat) (mu : String) (q : List (Term Nat)) : String :=
  s!"C {n'} {m} {encHist D} {encHist Dr} {encHist Do} {mu} " ++
    bit (verifyConsistency F q n' (mth F Dr) m (mth F (Do.take m)))

def inclLine (n' i j : Nat) (D Dr : List Nat) (d : Option Nat) (mu : String)
    (q : List (Term Nat)) : String :=
  let lh := match d with | some d => F.leaf d | none => .empty
  let ds := match d with | some d => toString d | none => "E"
  s!"I {n'} {i} {j} {encHist D} {encHist Dr} {ds} {mu} " ++
    bit (verifyInclusion F q n' (mth F Dr) i lh)

def sizes (n : Nat) : List Nat := (if n = 0 then [] else [n - 1]) ++ [n, n + 1]

def lines : List String :=
  -- The builders, every history in {0,1}^n, n ≤ 6.
  ((List.range 7).flatMap fun n => (hists n).flatMap fun D =>
    ((List.range (n + 1)).map fun m =>
      s!"GC {n} {m} {encHist D} {encProof (consistencyProof F m D)}") ++
    ((List.range n).map fun i => s!"GI {n} {i} {encHist D} {encProof (path F i D)}")) ++
  -- The verifiers, honest proofs, every pair of histories of one length in {0,1}^n, n ≤ 4.
  ((List.range 5).flatMap fun n => (hists n).flatMap fun D => (hists n).flatMap fun D' =>
    ((List.range (n + 1)).flatMap fun m =>
      let q := consistencyProof F m D'
      [consLine n m D' D' D "id" q, consLine n m D' D D "id" q]) ++
    ((List.range n).flatMap fun i =>
      let q := path F i D'
      [inclLine n i i D' D' (D[i]?) "id" q, inclLine n i i D' D (D[i]?) "id" q])) ++
  -- The mutation classes and tree sizes, four histories per length, n ≤ 6.
  ((List.range 7).flatMap fun n => (sample n).flatMap fun D =>
    ((List.range (n + 1)).flatMap fun m =>
      (mutations (consistencyProof F m D)).flatMap fun (mu, q) =>
        (sizes n).map fun n' => consLine n' m D D D mu q) ++
    ((List.range n).flatMap fun i =>
      (mutations (path F i D)).flatMap fun (mu, q) =>
        [D[i]?, some 9, none].flatMap fun d =>
          (sizes n).flatMap fun n' => (if n' = n then [i, n] else [i]).map fun i' =>
            inclLine n' i' i D D d mu q))

def render : String := "\n".intercalate lines ++ "\n"

end MerkleVectors

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--check", path] =>
    let contents ← IO.FS.readFile path
    if contents == MerkleVectors.render then
      IO.println s!"{path}: up to date ({MerkleVectors.lines.length} vectors)"
      return 0
    else
      IO.eprintln s!"{path}: out of date; regenerate with `lake exe merkle-vectors {path}`"
      return 1
  | [path] =>
    if path.startsWith "-" then
      IO.eprintln "usage: merkle-vectors [--check] <file>"
      return 2
    IO.FS.writeFile path MerkleVectors.render
    IO.println s!"{path}: {MerkleVectors.lines.length} vectors"
    return 0
  | _ =>
    IO.eprintln "usage: merkle-vectors [--check] <file>"
    return 2
