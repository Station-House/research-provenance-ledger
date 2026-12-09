// -*- mode: Bluespec; -*-
// The transparency log (SPEC §7): its checkpoints, the public checkpoint mirror (§7.3) and the
// witnesses (§7.4), with an adversarial sequencer. `lean/ProvenanceLedger/Log.lean` proves every
// conjunct of `inv` below for every reachable state, with no bound (SPEC §6, A-log).
//
// Two model layers are checked (not SPEC §5's RPL v1). The **unwitnessed layer** (labelled v1
// below) is the log without witnesses: the sequencer's signature, the clients' consistency checks
// and the mirror. The **witnessed layer** (v2) adds k-of-n witness cosignatures (§7.4). See
// `spec/quint/README.md` ("Assumptions and scope") for the full mapping to SPEC §6 assumptions
// (`A-hash`, `A-sig`, `A-mirror`, `A-witness`, `A-clock`) and out-of-model items.
//
// The sequencer keeps one or more histories (`branches`): honestly one, extended by appends; an
// adversarial one may rewrite (truncate and append something else) or fork (keep both histories
// and show each to someone). It signs checkpoints of any history. A checkpoint is (size, root);
// the root is modelled as the history itself (an ideal hash), so a consistency proof from
// checkpoint a to checkpoint b exists iff a's history is a prefix of b's.
//
// - Clients (holders of checkpoints) accept a served checkpoint only with a consistency proof from
//   their latest, ignore an older one that their latest extends, and raise an alarm otherwise.
// - The mirror (§7.3) is an independent append-only channel; the sequencer may publish any signed
//   checkpoint to it, or none. `compare` is the verifier CLI's check against it: the client's
//   latest checkpoint must be consistent with every mirrored one, and the mirrored checkpoints
//   must form a chain (a fork on the mirror is public even when the client's own checkpoint is
//   consistent with every mirrored one); otherwise it alarms. A checkpoint is verified once a
//   mirrored checkpoint extends it (only each seal's checkpoint is mirrored, so a checkpoint
//   served between seals is covered by a later seal's, not equal to one). A checkpoint the mirror
//   hasn't reached yet (every mirrored one a prefix of it) gets no verdict: the CLI waits, and
//   alarms if the mirror doesn't reach it within `P_seal + P_mmd` (§7.3); that bound alarm is
//   timing, assumed rather than modelled.
// - Witnessed layer (§7.4): N witnesses cosign; an honest witness cosigns only a consistent
//   extension of the last checkpoint it cosigned; compromised witnesses cosign anything; a
//   withholding witness cosigns nothing (`withheld`, unavailable or refusing). A checkpoint counts
//   with K cosignatures. Two inconsistent K-cosigned checkpoints need 2K − N compromised witnesses.
//   At SPEC §7.4's 4-of-5 example, `log_v2` checks that two compromised witnesses can't equivocate
//   and three can, and that one withheld cosignature doesn't stall the log and two do. (SPEC §7.4
//   tolerates only one colluding witness at 4-of-5, because the median cosignature time also needs
//   `2·f_wit < K` (O23), which this model doesn't cover; equivocation alone needs three keys. The
//   Lean proofs state the whole constraint as `WitnessOk`.)
// - A relying party is a party that acts on what a checkpoint holds only once that checkpoint is
//   mirrored. Like the CLI (§7.3), it treats a checkpoint as unverified until a mirrored
//   checkpoint equals or extends it, and it doesn't act while the mirror itself is forked (two
//   inconsistent mirrored checkpoints: the public fork `compare` alarms on) (`act`,
//   `inv_relyMirrored`; the instance `log_rely`).
//
// Parameter changes (§7.5) are not part of this model.
module logCore {
  pure val CLIENTS = Set(1, 2)
  const WITNESSES: Set[int]
  const K: int
  const N: int
  // v2: the sets of withholding witnesses an instance may start with ({{}} = none)
  const WITHHELD_CHOICES: Set[Set[int]]
  // whether the relying party acts in this instance (off in `log`, `log_k1` and `log_v2`, to keep
  // their state spaces to the properties they check)
  const RELYING: bool
  pure val MAX_LEN = 3
  pure val VALUES = Set(0, 1)
  pure val MAX_BRANCHES = 2

  type Cp = { size: int, root: List[int] }
  pure val GENESIS: Cp = { size: 0, root: [] }

  pure def cpOf(h: List[int]): Cp = { size: h.length(), root: h }
  pure def prefixOf(a: Cp, b: Cp): bool = a.size <= b.size and b.root.slice(0, a.size) == a.root
  pure def consistent(a: Cp, b: Cp): bool = prefixOf(a, b) or prefixOf(b, a)
  pure def last(l: List[Cp]): Cp = l[l.length() - 1]
  // what a client or witness verifies: a consistency proof from a to b (in the actions; the
  // invariants use prefixOf directly)
  pure def proof(a: Cp, b: Cp): bool = a.size <= b.size and b.root.slice(0, a.size) == a.root

  var branches: Set[List[int]]
  var issued: Set[Cp]
  var mirror: List[Cp]
  // client -> checkpoints it accepted, in order (genesis first); every checkpoint served to it
  var held: int -> List[Cp]
  var seen: int -> Set[Cp]
  var alarm: int -> bool
  // compared with the mirror since its latest acceptance
  var checked: int -> bool
  // the mirror's length at the client's latest comparison (-1: never compared)
  var cmpLen: int -> int
  // witness -> checkpoints it cosigned, in order (genesis first)
  var cosigned: int -> List[Cp]
  var compromised: Set[int]
  // v2: witnesses that withhold their cosignature (unavailable or refusing)
  var withheld: Set[int]
  // the relying party: the checkpoint holding what it is to act on (GENESIS = none yet), whether
  // it has acted, and whether it ever held that checkpoint while no mirrored checkpoint covered it
  // (a withheld checkpoint; ghost)
  var relyCp: Cp
  var acted: bool
  var relyWaited: bool
  // the mirror's length when the relying party acted (-1: not yet; ghost)
  var actLen: int

  action keepRely = all { relyCp' = relyCp, acted' = acted, relyWaited' = relyWaited, actLen' = actLen }

  action initWithW(c: Set[int], w: Set[int]): bool = all {
    branches' = Set([]),
    issued' = Set(GENESIS),
    mirror' = [],
    held' = CLIENTS.mapBy(_ => [GENESIS]),
    seen' = CLIENTS.mapBy(_ => Set()),
    alarm' = CLIENTS.mapBy(_ => false),
    checked' = CLIENTS.mapBy(_ => false),
    cmpLen' = CLIENTS.mapBy(_ => -1),
    cosigned' = WITNESSES.mapBy(_ => [GENESIS]),
    compromised' = c,
    withheld' = w,
    relyCp' = GENESIS, acted' = false, relyWaited' = false, actLen' = -1,
  }
  action initWith(c: Set[int]): bool = initWithW(c, Set())
  action init = {
    nondet c = WITNESSES.powerset().oneOf()
    nondet w = WITHHELD_CHOICES.oneOf()
    initWithW(c, w)
  }

  action keepClients = all { held' = held, seen' = seen, alarm' = alarm, checked' = checked, cmpLen' = cmpLen }

  // the sequencer appends an entry to a history
  action extend(b: List[int], v: int): bool = all {
    b.length() < MAX_LEN,
    branches' = branches.exclude(Set(b)).union(Set(b.append(v))),
    issued' = issued, mirror' = mirror, keepClients, cosigned' = cosigned, compromised' = compromised, withheld' = withheld, keepRely,
  }

  // adversarial: rewrite history from position n, keeping the old history too (a fork); serving
  // only the new one later is a rollback
  action fork(b: List[int], n: int, v: int): bool = all {
    branches.size() < MAX_BRANCHES,
    n < b.length(),
    branches' = branches.union(Set(b.slice(0, n).append(v))),
    issued' = issued, mirror' = mirror, keepClients, cosigned' = cosigned, compromised' = compromised, withheld' = withheld, keepRely,
  }

  // the sequencer signs a checkpoint of a history
  action sign(b: List[int]): bool = all {
    issued' = issued.union(Set(cpOf(b))),
    branches' = branches, mirror' = mirror, keepClients, cosigned' = cosigned, compromised' = compromised, withheld' = withheld, keepRely,
  }

  // the sequencer publishes a signed checkpoint to the mirror (append-only, independent)
  action publish(cp: Cp): bool = all {
    mirror.length() < 4,
    mirror' = mirror.append(cp),
    branches' = branches, issued' = issued, keepClients, cosigned' = cosigned, compromised' = compromised, withheld' = withheld, keepRely,
  }

  // a client is served a checkpoint (with a consistency proof from its latest, if one exists)
  action serve(c: int, cp: Cp): bool = {
    val l = last(held.get(c))
    all {
      seen' = seen.setBy(c, x => x.union(Set(cp))),
      if (proof(l, cp)) all {
        held' = held.setBy(c, h => if (cp == l) h else h.append(cp)),
        checked' = checked.set(c, checked.get(c) and cp == l),
        alarm' = alarm,
      } else if (proof(cp, l)) all {
        // an older checkpoint that its latest extends: stale, ignored (pure truncation is
        // indistinguishable from a stale cache and is left to receipts and the maximum merge delay)
        held' = held, checked' = checked, alarm' = alarm,
      } else all {
        // no consistency proof exists: a rewritten or forked history
        held' = held, checked' = checked, alarm' = alarm.set(c, true),
      },
      cmpLen' = cmpLen,
      branches' = branches, issued' = issued, mirror' = mirror, cosigned' = cosigned,
      compromised' = compromised, withheld' = withheld, keepRely,
    }
  }

  // the CLI compares the client's latest checkpoint with the mirror
  action compare(c: int): bool = {
    val l = last(held.get(c))
    // a mirrored checkpoint extends l (sound together with `forked`: two inconsistent checkpoints
    // can't both be covered by a chain)
    val mirrored = mirror.indices().exists(i => proof(l, mirror[i]))
    val clash = mirror.indices().exists(i => not(proof(mirror[i], l) or proof(l, mirror[i])))
    // the mirror itself is a chain: every two mirrored checkpoints are consistent
    val forked = mirror.indices().exists(i => mirror.indices().exists(j =>
      not(proof(mirror[i], mirror[j]) or proof(mirror[j], mirror[i]))))
    all {
      l != GENESIS,
      // a verdict: verified (mirrored) or an alarm; neither while the mirror is behind l
      checked' = checked.set(c, checked.get(c) or mirrored or clash or forked),
      cmpLen' = cmpLen.set(c, mirror.length()),
      alarm' = if (clash or forked) alarm.set(c, true) else alarm,
      held' = held, seen' = seen,
      branches' = branches, issued' = issued, mirror' = mirror, cosigned' = cosigned,
      compromised' = compromised, withheld' = withheld, keepRely,
    }
  }

  // v2: a witness cosigns a signed checkpoint; an honest one only a consistent extension of the
  // last checkpoint it cosigned
  action cosign(wi: int, cp: Cp): bool = all {
    not(withheld.contains(wi)),
    compromised.contains(wi) or proof(last(cosigned.get(wi)), cp),
    not(cosigned.get(wi).indices().exists(i => cosigned.get(wi)[i] == cp)),
    cosigned' = cosigned.setBy(wi, l => l.append(cp)),
    branches' = branches, issued' = issued, mirror' = mirror, keepClients, compromised' = compromised, withheld' = withheld, keepRely,
  }

  // a checkpoint mirrored, or extended by a mirrored one (the CLI's "verified")
  def mirrored(cp: Cp): bool = mirror.indices().exists(i => proof(cp, mirror[i]))

  // the relying party is served the checkpoint that holds what it is to act on (the sequencer
  // signed it); it notes whether the mirror covers it yet
  action relyServe(cp: Cp): bool = all {
    RELYING, relyCp == GENESIS, cp != GENESIS,
    relyCp' = cp, acted' = false, relyWaited' = not(mirrored(cp)), actLen' = actLen,
    branches' = branches, issued' = issued, mirror' = mirror, keepClients, cosigned' = cosigned,
    compromised' = compromised, withheld' = withheld,
  }

  // the mirror is forked: two mirrored checkpoints are inconsistent (as `compare`'s `forked`)
  def mirrorForked: bool = mirror.indices().exists(i => mirror.indices().exists(j =>
    not(proof(mirror[i], mirror[j]) or proof(mirror[j], mirror[i]))))

  // the relying party acts only once a mirrored checkpoint equals or extends its checkpoint, and
  // not while the mirror is forked (as `compare`, which alarms on a forked mirror). `compare`'s
  // clash (a mirrored checkpoint inconsistent with the client's) needs no test of its own here:
  // with a mirrored checkpoint extending the relying party's, a clashing one would be inconsistent
  // with that one too, a fork
  action act: bool = all {
    RELYING, relyCp != GENESIS, not(acted),
    mirrored(relyCp),
    not(mirrorForked),
    acted' = true, relyCp' = relyCp, relyWaited' = relyWaited, actLen' = mirror.length(),
    branches' = branches, issued' = issued, mirror' = mirror, keepClients, cosigned' = cosigned,
    compromised' = compromised, withheld' = withheld,
  }

  action step = any {
    nondet b = branches.oneOf()
    nondet v = VALUES.oneOf()
    nondet n = 0.to(MAX_LEN - 1).oneOf()
    any { extend(b, v), fork(b, n, v), sign(b) },
    nondet cp = issued.oneOf()
    nondet c = CLIENTS.oneOf()
    nondet wi = WITNESSES.oneOf()
    any { publish(cp), serve(c, cp), compare(c), cosign(wi, cp), relyServe(cp), act },
  }

  def cosigners(cp: Cp): Set[int] =
    WITNESSES.filter(wi => cosigned.get(wi).indices().exists(i => cosigned.get(wi)[i] == cp))

  // ---- properties ----

  // v1, rollback: a client that has been served two checkpoints with no consistency proof
  // between them (a rewritten history) has raised the alarm. It checks only against its latest
  // accepted checkpoint, which suffices: what it accepted is a chain
  val inv_rollback = CLIENTS.forall(c =>
    (held.get(c).indices().forall(i => held.get(c).indices().forall(j =>
       i <= j implies prefixOf(held.get(c)[i], held.get(c)[j])))) and
    (seen.get(c).exists(x => seen.get(c).exists(y => not(consistent(x, y)))) implies alarm.get(c)))

  // v1, split view: two clients holding inconsistent checkpoints, each of which has compared
  // its latest with the mirror since accepting it: at least one has raised the alarm
  val inv_split = CLIENTS.forall(c1 => CLIENTS.forall(c2 =>
    (checked.get(c1) and checked.get(c2) and
     held.get(c1).indices().exists(i => held.get(c2).indices().exists(j =>
       not(consistent(held.get(c1)[i], held.get(c2)[j]))))) implies (alarm.get(c1) or alarm.get(c2))))

  // v2, equivocation: two inconsistent checkpoints that both carry K cosignatures need at least
  // 2K − N compromised witness keys (the two signer sets overlap in 2K − N witnesses, and an honest
  // witness never cosigns two inconsistent checkpoints). This is K only when K = N
  val inv_equiv =
    issued.forall(x => issued.forall(y =>
      (not(consistent(x, y)) and cosigners(x).size() >= K and cosigners(y).size() >= K) implies
        compromised.size() >= 2 * K - N)) and
    WITNESSES.forall(wi => not(compromised.contains(wi)) implies
      cosigned.get(wi).indices().forall(i => cosigned.get(wi).indices().forall(j =>
        consistent(cosigned.get(wi)[i], cosigned.get(wi)[j]))))

  // v1, a forked mirror: a client that compared with the mirror after two inconsistent
  // checkpoints were on it has raised the alarm
  val inv_mirror = CLIENTS.forall(c =>
    (cmpLen.get(c) >= 0 and mirror.indices().exists(i => mirror.indices().exists(j =>
       i < cmpLen.get(c) and j < cmpLen.get(c) and not(consistent(mirror[i], mirror[j]))))) implies alarm.get(c))

  // no false alarm: while the sequencer has signed a single never-rewritten history (every two
  // issued checkpoints consistent), no client alarms, though a client may hold a checkpoint
  // served between seals and the mirror holds only later ones
  val inv_noFalseAlarm =
    issued.forall(x => issued.forall(y => consistent(x, y))) implies CLIENTS.forall(c => not(alarm.get(c)))

  // v2 liveness bound (§7.4, `N − K` unavailable witnesses tolerated): with more than N − K
  // witnesses withholding, no checkpoint past genesis gathers K cosignatures: the log stalls
  // (2 of 5 at 4-of-5)
  val inv_v2_stall = withheld.size() > N - K implies
    issued.forall(cp => cp == GENESIS or cosigners(cp).size() < K)

  // the relying party acts only once a checkpoint in the mirror prefix it saw (indices < actLen)
  // equals or extends its checkpoint; a withheld checkpoint delays it. And not on a publicly
  // forked mirror: that same prefix held no two inconsistent checkpoints when it acted (so none
  // inconsistent with its checkpoint either)
  val inv_relyMirrored = acted implies (relyCp != GENESIS and
    mirror.indices().exists(i => i < actLen and proof(relyCp, mirror[i])) and
    actLen >= 0 and mirror.indices().forall(i => mirror.indices().forall(j =>
      (i < actLen and j < actLen) implies consistent(mirror[i], mirror[j]))))

  val inv = and { inv_rollback, inv_split, inv_mirror, inv_equiv, inv_noFalseAlarm,
                  inv_v2_stall, inv_relyMirrored }

  // ---- reachability witnesses: each should be violated (a trace exists) ----
  // inv_rollback: a client is served a rewritten history after accepting the original (its
  // alarm fires), including a shorter one (the sequencer rolled back and appended)
  val wit_rollbackSeen = CLIENTS.forall(c => not(seen.get(c).exists(x => seen.get(c).exists(y => not(consistent(x, y))))))
  val wit_rollbackShorter = CLIENTS.forall(c => not(alarm.get(c) and
    seen.get(c).exists(y => not(consistent(y, last(held.get(c)))) and y.size < last(held.get(c)).size)))
  // a client's view grows (accepts an extension)
  val wit_accepted = CLIENTS.forall(c => held.get(c).length() < 3)
  // inv_split: two clients hold inconsistent views and have both compared with the mirror;
  // once with both views on the mirror, once with a view left off it
  val wit_splitChecked = not(CLIENTS.exists(c1 => CLIENTS.exists(c2 => checked.get(c1) and checked.get(c2) and
    not(consistent(last(held.get(c1)), last(held.get(c2)))))))
  val wit_splitUnmirrored = not(CLIENTS.exists(c1 => CLIENTS.exists(c2 => checked.get(c1) and checked.get(c2) and
    not(consistent(last(held.get(c1)), last(held.get(c2)))) and
    not(mirror.indices().exists(i => mirror[i] == last(held.get(c1)))))))
  // inv_mirror: a client whose own checkpoint is mirrored and consistent with every mirrored
  // one compares while the mirror holds a fork
  val wit_mirrorForked = not(CLIENTS.exists(c => cmpLen.get(c) >= 0 and {
    val l = last(held.get(c))
    mirror.indices().exists(i => mirror[i] == l and i < cmpLen.get(c)) and
    mirror.indices().forall(i => i < cmpLen.get(c) implies consistent(mirror[i], l)) and
    mirror.indices().exists(i => mirror.indices().exists(j =>
      i < cmpLen.get(c) and j < cmpLen.get(c) and not(consistent(mirror[i], mirror[j]))))
  }))
  // ... and the invariant's antecedent alone, which a trace of 8 steps reaches (extend, fork, two
  // signs, two publishes, a serve, a compare), short enough for a bounded model checker
  val wit_mirrorForkCompared = not(CLIENTS.exists(c => cmpLen.get(c) >= 0 and
    mirror.indices().exists(i => mirror.indices().exists(j =>
      i < cmpLen.get(c) and j < cmpLen.get(c) and not(consistent(mirror[i], mirror[j]))))))
  // inv_noFalseAlarm, inv_split: a client verified (compared, no alarm) whose checkpoint is not
  // itself on the mirror, only extended by a mirrored one
  val wit_intermediateVerified = not(CLIENTS.exists(c => checked.get(c) and not(alarm.get(c)) and
    not(mirror.indices().exists(i => mirror[i] == last(held.get(c))))))
  // inv_noFalseAlarm: a comparison while the mirror is behind the client's checkpoint (no verdict)
  val wit_compareAhead = not(CLIENTS.exists(c => cmpLen.get(c) >= 0 and not(checked.get(c)) and
    last(held.get(c)) != GENESIS))
  // inv_equiv: an equivocation (two inconsistent K-cosigned checkpoints), with fewer than K
  // compromised witnesses
  val wit_equivocation = not(issued.exists(x => issued.exists(y =>
    not(consistent(x, y)) and cosigners(x).size() >= K and cosigners(y).size() >= K)))
  val wit_equivFewerThanK = not(compromised.size() < K and issued.exists(x => issued.exists(y =>
    not(consistent(x, y)) and cosigners(x).size() >= K and cosigners(y).size() >= K)))
  // ... with no compromised witness at all: reachable only when 2K ≤ N (`log_k1`)
  val wit_equivNoneCompromised = not(compromised == Set() and issued.exists(x => issued.exists(y =>
    not(consistent(x, y)) and cosigners(x).size() >= K and cosigners(y).size() >= K)))
  // inv_equiv at 4-of-5 (`log_v2`): three compromised witnesses can equivocate ...
  val wit_equivThree = not(compromised.size() == 3 and issued.exists(x => issued.exists(y =>
    not(consistent(x, y)) and cosigners(x).size() >= K and cosigners(y).size() >= K)))
  // ... and two get no further than K and K − 1 on two inconsistent checkpoints
  val wit_equivTwoBlocked = not(compromised.size() == 2 and issued.exists(x => issued.exists(y =>
    not(consistent(x, y)) and cosigners(x).size() >= K and cosigners(y).size() == K - 1)))
  // inv_v2_stall: with one witness withholding (one unavailable witness tolerated) a checkpoint
  // still gathers K ...
  val wit_oneWithheldCosigned = not(withheld.size() == 1 and
    issued.exists(cp => cp != GENESIS and cosigners(cp).size() >= K))
  // ... and with two, every other witness cosigns one and it stays at K − 1
  val wit_twoWithheldStalled = not(withheld.size() == 2 and
    issued.exists(cp => cp != GENESIS and cosigners(cp).size() == K - 1))
  // inv_relyMirrored (`log_rely`): the relying party held a checkpoint the mirror didn't cover
  // (withheld), and acted only after it was mirrored
  val wit_actDelayed = not(acted and relyWaited)
  // ... and a relying party holding an unmirrored checkpoint, not acted
  val wit_relyWaiting = not(relyCp != GENESIS and not(mirrored(relyCp)) and not(acted))
  // inv_relyMirrored, the fork clause: the relying party's checkpoint is mirrored and consistent
  // with every mirrored one, but the mirror is forked: it doesn't act
  val wit_relyForkBlocked = not(relyCp != GENESIS and mirrored(relyCp) and not(acted) and
    mirror.indices().forall(i => consistent(mirror[i], relyCp)) and mirrorForked)
  // inv_relyMirrored, the fork clause: the relying party acted with more than one checkpoint
  // mirrored, all on one chain (the fork clause's antecedent reached)
  val wit_actChain = not(acted and actLen >= 2)
}

// Three witnesses, a checkpoint counts with two cosignatures. 2-of-3 can't tolerate any colluding
// witness (`f ≥ 1`): `2K − N = 1`, so `f < 2K − N` and `2f < K` both fail at `f ≥ 1`. This
// instance is kept, small, for the unwitnessed-layer properties (rollback, split view, the
// mirror); SPEC §7.4's 4-of-5 example is `log_v2`
module log {
  import logCore(WITNESSES = Set(1, 2, 3), K = 2, N = 3, WITHHELD_CHOICES = Set(Set()), RELYING = false).*

  // ---- tests ----
  // a client accepts [0], then is served a rewritten history [1]: it alarms; the mirror is empty,
  // so comparing gives no verdict yet; once [1] is mirrored, comparing alarms too
  run rollbackTest =
    init
      .then(extend([], 0)).then(sign([0])).then(serve(1, cpOf([0])))
      .then(fork([0], 0, 1)).then(sign([1])).then(serve(1, cpOf([1])))
      .then(all { assert(alarm.get(1) and last(held.get(1)) == cpOf([0]) and inv), compare(1) })
      .then(all { assert(alarm.get(1) and not(checked.get(1)) and inv), publish(cpOf([1])) })
      .then(compare(1))
      .then(all { assert(alarm.get(1) and checked.get(1) and inv), serve(2, cpOf([1])) })

  // an honest sequencer serves [0], appends, seals and mirrors [0, 0]: the client's [0] is covered
  // by the mirrored checkpoint, and comparing verifies it without an alarm; before the mirror
  // reaches it, comparing gives no verdict
  run intermediateVerifiedTest =
    init
      .then(extend([], 0)).then(sign([0])).then(serve(1, cpOf([0])))
      .then(compare(1))
      .then(all { assert(not(alarm.get(1)) and not(checked.get(1))), extend([0], 0) })
      .then(sign([0, 0])).then(publish(cpOf([0, 0])))
      .then(compare(1))
      .then(all { assert(not(alarm.get(1)) and checked.get(1) and inv), serve(2, cpOf([0, 0])) })

  // two clients on a forked log, both views mirrored: each comparison alarms
  run splitTest =
    init
      .then(extend([], 0)).then(fork([0], 0, 1)).then(sign([0])).then(sign([1]))
      .then(serve(1, cpOf([0]))).then(serve(2, cpOf([1])))
      .then(publish(cpOf([0]))).then(publish(cpOf([1])))
      .then(compare(1)).then(compare(2))
      .then(all { assert(alarm.get(1) and alarm.get(2) and inv), compare(1) })

  // a forked mirror: the client holds [0], which is mirrored and consistent with every mirrored
  // checkpoint, but the mirror holds a fork ([0, 0] and [0, 1]): comparing alarms
  run mirrorForkTest =
    init
      .then(extend([], 0)).then(sign([0])).then(extend([0], 0)).then(sign([0, 0]))
      .then(fork([0, 0], 1, 1)).then(sign([0, 1]))
      .then(serve(1, cpOf([0])))
      .then(publish(cpOf([0]))).then(publish(cpOf([0, 0]))).then(publish(cpOf([0, 1])))
      .then(all { assert(not(alarm.get(1))), compare(1) })
      .then(all { assert(alarm.get(1) and inv), compare(1) })
}

// Two witnesses, a checkpoint counts with one cosignature (2K ≤ N): an equivocation needs no
// witness key at all, only the sequencer's
module log_k1 {
  import logCore(WITNESSES = Set(1, 2), K = 1, N = 2, WITHHELD_CHOICES = Set(Set()), RELYING = false).*

  run equivNoKeyTest =
    initWith(Set())
      .then(extend([], 0)).then(fork([0], 0, 1)).then(sign([0])).then(sign([1]))
      .then(cosign(1, cpOf([0])))
      .then(cosign(2, cpOf([1])))
      .then(all { assert(not(wit_equivNoneCompromised) and inv), sign([0]) })
}

// Witnessed layer at SPEC §7.4's 4-of-5 example (one unavailable witness tolerated). Two
// compromised witnesses can't equivocate (2K − N = 3 keys are needed) and three can; one
// withholding witness doesn't stall the log and two do
module log_v2 {
  import logCore(WITNESSES = Set(1, 2, 3, 4, 5), K = 4, N = 5,
                 WITHHELD_CHOICES = Set(Set(), Set(5), Set(4, 5)), RELYING = false).*

  // three compromised witnesses (1, 2, 3) cosign both sides of a fork, with one honest witness each
  run equivThreeTest =
    initWithW(Set(1, 2, 3), Set())
      .then(extend([], 0)).then(fork([0], 0, 1)).then(sign([0])).then(sign([1]))
      .then(cosign(1, cpOf([0]))).then(cosign(2, cpOf([0]))).then(cosign(3, cpOf([0])))
      .then(cosign(4, cpOf([0])))
      .then(cosign(1, cpOf([1]))).then(cosign(2, cpOf([1]))).then(cosign(3, cpOf([1])))
      .then(cosign(5, cpOf([1])))
      .then(all { assert(not(wit_equivThree) and inv), sign([0]) })

  // two compromised: the honest witnesses that cosigned [0] refuse [1], which stays at three
  run equivTwoTest =
    initWithW(Set(1, 2), Set())
      .then(extend([], 0)).then(fork([0], 0, 1)).then(sign([0])).then(sign([1]))
      .then(cosign(1, cpOf([0]))).then(cosign(2, cpOf([0]))).then(cosign(3, cpOf([0])))
      .then(cosign(4, cpOf([0])))
      .then(cosign(1, cpOf([1]))).then(cosign(2, cpOf([1]))).then(cosign(5, cpOf([1])))
      .then(all { assert(cosigners(cpOf([1])).size() == 3 and not(wit_equivTwoBlocked) and inv), sign([0]) })
      .then(cosign(3, cpOf([1])).fail())

  // two withholding witnesses: the other three cosign, and the checkpoint stays below K
  run stallTest =
    initWithW(Set(), Set(4, 5))
      .then(extend([], 0)).then(sign([0]))
      .then(cosign(1, cpOf([0]))).then(cosign(2, cpOf([0]))).then(cosign(3, cpOf([0])))
      .then(all { assert(cosigners(cpOf([0])).size() == 3 and not(wit_twoWithheldStalled) and inv), sign([0]) })
}

// The relying party, alongside the clients: one witness, so the witnessed layer stays trivial
module log_rely {
  import logCore(WITNESSES = Set(1), K = 1, N = 1, WITHHELD_CHOICES = Set(Set()), RELYING = true).*

  // the relying party's checkpoint [0] is withheld from the mirror: it can't act; once [0, 0],
  // which extends it, is mirrored, it does
  run actDelayedTest =
    init
      .then(extend([], 0)).then(sign([0])).then(relyServe(cpOf([0])))
      .then(all { assert(relyWaited and not(acted)), extend([0], 0) })
      .then(sign([0, 0])).then(publish(cpOf([0, 0])))
      .then(act)
      .then(all { assert(acted and inv), sign([0]) })
  run actWithheldTest =
    init
      .then(extend([], 0)).then(sign([0])).then(relyServe(cpOf([0])))
      .then(act.fail())
  // a forked mirror: the relying party holds [0], which the mirror covers and every mirrored
  // checkpoint is consistent with, but the mirror holds [0, 0] and [0, 1], a public fork: it
  // doesn't act, and the CLI comparing then alarms
  run actForkedTest =
    init
      .then(extend([], 0)).then(sign([0])).then(extend([0], 0)).then(sign([0, 0]))
      .then(fork([0, 0], 1, 1)).then(sign([0, 1]))
      .then(relyServe(cpOf([0])))
      .then(publish(cpOf([0, 0]))).then(publish(cpOf([0, 1])))
      .then(all { assert(mirrored(relyCp) and mirrorForked and inv), act.fail() })
}
