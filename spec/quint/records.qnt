// -*- mode: Bluespec; -*-
// The sequencer's append paths in RPL mode, and how readers classify what they append (SPEC §7.2,
// §9; SPEC §20 O28). `lean/ProvenanceLedger/Records.lean` proves every conjunct of `inv` below
// for every reachable state, with no bound; `lean/ProvenanceLedger/RecordFormat.lean` (O29)
// proves the byte-level facts this model takes as its abstraction of an entry.
//
// The routes (`crates/rpl-log-worker`, RPL mode, that is with an RPL genesis):
// - the sequencer's start: leaf 0 is the operator-pinned genesis (format byte `0x03`, or `0x02`),
//   appended once, before any other entry (Azul's sequencer queues it when it initializes, on
//   its first request or on `POST /init`);
// - `POST /add-entry`, gated by `SUBMIT_TOKEN` (fails closed when unset, as in production, SPEC
//   §7.9), which refuses every entry starting with one of the reserved prefixes `rpl-record/`,
//   `rpl-seal-record/` and `rpl-seal-nudge/`, and appends any other entry as it is;
// - `POST /add-record`, gated by per-writer bearer tokens: a token authenticates one writer, and
//   the route appends an entry only if it parses as an `rpl-record/v1` record of a kind this build
//   knows, names the authenticated writer as `writer`, and has a kind and a context in that
//   writer's allowlists;
// - `POST /seal` and `POST /seal/nudge`, gated by the operator's `SEAL_TOKEN`, which append a
//   seal record and a seal nudge (the route builds the entry; the seal floor and the one-at-a-time
//   gate only refuse more requests, so they are not modelled).
//
// The adversary submits any entry to every route, with no token, presenting `SUBMIT_TOKEN`'s
// value (the worst case: whoever can use it; when it is unset the route fails closed whatever is
// presented), and with the token of every writer in `LEAKED` (configured or not). The operator
// alone holds `SEAL_TOKEN`; each configured writer holds its own token and may submit any entry (a
// buggy writer).
//
// **Tokens are distinct by construction (a modelling assumption).** A credential (`Cred`) is a
// disjoint sum: no credential, `SUBMIT_TOKEN`'s value, `SEAL_TOKEN`, or writer `w`'s token. So the
// model assumes that the token values are pairwise distinct: every writer's, `SUBMIT_TOKEN` and
// `SEAL_TOKEN`. The code enforces this in `authenticated_writer` (`crates/rpl-log-worker`) rather
// than by construction: an unset or empty writer secret matches nothing, a value two writers share
// opens neither, and a writer token equal to `SUBMIT_TOKEN` or `SEAL_TOKEN` is refused. The opaque
// token values and that check are not modelled.
//
// **The abstraction of an entry.** An entry is its byte string; the model keeps only what the
// routes and the readers distinguish (the record format, `crates/rpl-tlog`'s `record` module and
// SPEC §9: how readers classify an entry): its `head`, which byte prefix it starts with
// (`GenesisFmt`: first byte `0x02` or `0x03`; `RecV1`: the first line is `rpl-record/v1`;
// `RecOther`: the first line is `rpl-record/v<N>`, `N` a canonical version other than 1;
// `RecBadVersion`: `rpl-record/` with any other first line; `SealRec`: `rpl-seal-record/`;
// `SealNudge`: `rpl-seal-nudge/`; `Opaque`: anything else), the record fields
// the route checks (`writer`, `kind`, `context`; the kind `"!malformed"` stands for an entry
// whose kind line isn't well-formed), and `wf`, whether the whole entry parses as a record of its
// kind. That these heads are disjoint, that an encoded record has head `RecV1`, and that
// `classify` over bytes is this model's `classify` over the abstraction, is O29
// (`RecordFormat.lean`).
//
// Each leaf carries ghost fields readers never see: the route that appended it, the writer whose
// token authenticated it ("" for other routes), and whether the adversary submitted it.
module recordsCore {
  // whether the deployment sets SUBMIT_TOKEN (production: unset, SPEC §7.9)
  const SUBMIT_SET: bool
  // the writers whose /add-record token the adversary holds
  const LEAKED: Set[str]

  // the configured writers, each with its own token, and their allowlists. The build knows two
  // kinds; `AC2` is allowlisted for `lab` only, so the kinds allowlist refuses `platform`'s. `lab`
  // also allowlists a kind this build doesn't know (a misconfiguration the route still refuses).
  // `eve` is not a configured writer (one removed from the configuration, say), but the model
  // still gives it allowlists, so that only the configured-writer check refuses its token
  pure val WRITERS = Set("platform", "lab")
  pure val AC1 = "assessment-commitment/1"
  pure val AC2 = "other-known/1"
  pure val FUTURE = "future-kind/1"
  pure val MALFORMED_KIND = "!malformed"
  pure val KNOWN_KINDS = Set(AC1, AC2)
  pure def allowedKinds(w: str): Set[str] =
    if (w == "platform") Set(AC1) else if (w == "lab") Set(AC1, AC2, FUTURE)
    else if (w == "eve") Set(AC1) else Set()
  pure def allowedContexts(w: str): Set[str] =
    if (w == "platform") Set("ctx-a") else if (w == "lab") Set("ctx-b")
    else if (w == "eve") Set("ctx-a") else Set()

  // what the adversary may write into an entry
  pure val NAMES = Set("platform", "lab", "eve")
  pure val KINDS = Set(AC1, AC2, FUTURE, MALFORMED_KIND)
  pure val CONTEXTS = Set("ctx-a", "ctx-b")
  pure val MAX_LEN = 6

  type Head = GenesisFmt | RecV1 | RecOther | RecBadVersion | SealRec | SealNudge | Opaque
  type Entry = { head: Head, writer: str, kind: str, context: str, wf: bool }
  type Route = RStart | RAddEntry | RAddRecord | RSeal | RNudge
  type Cred = NoCred | SubmitTok | SealTok | WriterTok(str)
  // `route`, `auth` and `adv` are ghost
  type Leaf = { entry: Entry, route: Route, auth: str, adv: bool }
  type Class = CGenesis | CSealRecord | CSealNudge | CRecord | CUnknownVersion | CUnknownKind
             | CMalformed | COther

  pure val HEADS = Set(GenesisFmt, RecV1, RecOther, RecBadVersion, SealRec, SealNudge, Opaque)
  pure val ENTRIES: Set[Entry] =
    tuples(HEADS, NAMES, KINDS, CONTEXTS, Set(true, false))
      .map(t => { head: t._1, writer: t._2, kind: t._3, context: t._4, wf: t._5 })

  // the entries the sequencer and the seal routes build themselves
  pure val GENESIS_ENTRY: Entry = { head: GenesisFmt, writer: "", kind: "", context: "", wf: true }
  pure val SEAL_ENTRY: Entry = { head: SealRec, writer: "", kind: "", context: "", wf: true }
  pure val NUDGE_ENTRY: Entry = { head: SealNudge, writer: "", kind: "", context: "", wf: true }
  pure val GENESIS_LEAF: Leaf = { entry: GENESIS_ENTRY, route: RStart, auth: "", adv: false }

  // starts with `rpl-record/` (`is_record_entry`)
  pure def isRecordPrefix(h: Head): bool = h == RecV1 or h == RecOther or h == RecBadVersion
  // the prefixes `/add-entry` refuses
  pure def reserved(h: Head): bool = isRecordPrefix(h) or h == SealRec or h == SealNudge

  // `/add-record`'s check for writer `w` (authenticated by its token)
  pure def recordOk(w: str, e: Entry): bool = and {
    e.head == RecV1, e.wf, KNOWN_KINDS.contains(e.kind), e.writer == w,
    allowedKinds(w).contains(e.kind), allowedContexts(w).contains(e.context),
  }

  // `rpl-tlog`'s `record::classify` (leaf 0 is handled by the caller, by index: `readAt`)
  pure def classify(e: Entry): Class = match e.head {
    | SealRec => CSealRecord
    | SealNudge => CSealNudge
    | RecOther => CUnknownVersion
    | RecBadVersion => CMalformed
    | RecV1 =>
      if (e.kind == MALFORMED_KIND) CMalformed
      else if (not(KNOWN_KINDS.contains(e.kind))) CUnknownKind
      else if (e.wf) CRecord
      else CMalformed
    | GenesisFmt => COther
    | Opaque => COther
  }

  pure def writerOf(c: Cred): str = match c { | WriterTok(w) => w | _ => "" }
  pure def isWriterTok(c: Cred): bool = match c { | WriterTok(_) => true | _ => false }

  // the credentials the adversary presents (`SubmitTok`: `SUBMIT_TOKEN`'s value, or, when it is
  // unset, whatever would match an unset secret: the route fails closed)
  pure val ADV_CREDS: Set[Cred] = Set(NoCred, SubmitTok).union(LEAKED.map(w => WriterTok(w)))

  var log: List[Leaf]

  // how a reader classifies leaf i: leaf 0 by index, every other by its bytes
  def readAt(i: int): Class = if (i == 0) CGenesis else classify(log[i].entry)
  // the seal scan (`SealScanner`) reads an entry at an index past 0 as a seal record (to count,
  // or to alarm on) exactly when it starts with `rpl-seal-record/`
  def scanned(i: int): bool = i > 0 and readAt(i) == CSealRecord

  action init = log' = []

  action appendLeaf(l: Leaf): bool = all { log.length() < MAX_LEN, log' = log.append(l) }

  // the sequencer's start: the genesis as leaf 0, once
  action start = all { log.length() == 0, appendLeaf(GENESIS_LEAF) }

  action addEntry(c: Cred, e: Entry, adv: bool): bool = all {
    log.length() > 0, SUBMIT_SET, c == SubmitTok, not(reserved(e.head)),
    appendLeaf({ entry: e, route: RAddEntry, auth: "", adv: adv }),
  }

  action addRecord(c: Cred, e: Entry, adv: bool): bool = all {
    log.length() > 0, isWriterTok(c), WRITERS.contains(writerOf(c)), recordOk(writerOf(c), e),
    appendLeaf({ entry: e, route: RAddRecord, auth: writerOf(c), adv: adv }),
  }

  action seal(c: Cred, adv: bool): bool = all {
    log.length() > 0, c == SealTok,
    appendLeaf({ entry: SEAL_ENTRY, route: RSeal, auth: "", adv: adv }),
  }

  action nudge(c: Cred, adv: bool): bool = all {
    log.length() > 0, c == SealTok,
    appendLeaf({ entry: NUDGE_ENTRY, route: RNudge, auth: "", adv: adv }),
  }

  action step = any {
    start,
    // the adversary: every route, with each credential it holds, any entry
    nondet c = ADV_CREDS.oneOf()
    nondet e = ENTRIES.oneOf()
    any { addEntry(c, e, true), addRecord(c, e, true), seal(c, true), nudge(c, true) },
    // the operator, with SEAL_TOKEN
    seal(SealTok, false),
    nudge(SealTok, false),
    // a configured writer, with its own token, submitting any entry
    nondet w = WRITERS.oneOf()
    nondet e2 = ENTRIES.oneOf()
    addRecord(WriterTok(w), e2, false),
  }

  // ---- properties ----

  // leaf 0 is the genesis, and only the sequencer's start appends it (at leaf 0 only)
  val inv_genesis =
    (log.length() > 0 implies log[0] == GENESIS_LEAF) and
    log.indices().forall(i => log[i].route == RStart implies i == 0)

  // every seal-record entry was appended by `/seal`, every seal nudge by `/seal/nudge`, and
  // both routes append only for the operator
  val inv_sealRoutes = log.indices().forall(i =>
    (log[i].entry.head == SealRec implies log[i].route == RSeal) and
    (log[i].entry.head == SealNudge implies log[i].route == RNudge) and
    ((log[i].route == RSeal or log[i].route == RNudge) implies not(log[i].adv)))

  // every `rpl-record/` entry was appended by `/add-record`, is a well-formed v1 record of a known
  // kind, names as `writer` the configured writer whose token authenticated it, and has a kind
  // and a context in that writer's allowlists; and `/add-record` appends nothing else. (`recordOk`'s
  // conditions are stated one by one, not through `recordOk`, which the guard uses: weakening the
  // guard's helper then breaks this conjunct.)
  val inv_records = log.indices().forall(i =>
    (isRecordPrefix(log[i].entry.head) implies and {
      log[i].route == RAddRecord, WRITERS.contains(log[i].auth),
      log[i].entry.head == RecV1, log[i].entry.wf, KNOWN_KINDS.contains(log[i].entry.kind),
      log[i].entry.writer == log[i].auth, allowedKinds(log[i].auth).contains(log[i].entry.kind),
      allowedContexts(log[i].auth).contains(log[i].entry.context),
    }) and
    (log[i].route == RAddRecord implies isRecordPrefix(log[i].entry.head)))

  // a leaked token adds only records of its own writer: every record the adversary appended
  // names a leaked writer, so every record naming an unleaked writer came from that writer
  val inv_leak = log.indices().forall(i =>
    (log[i].route == RAddRecord and log[i].adv) implies LEAKED.contains(log[i].auth)) and
    log.indices().forall(i =>
      (readAt(i) == CRecord and not(LEAKED.contains(log[i].entry.writer))) implies not(log[i].adv))

  // the reader yields `Record` exactly for the entries `/add-record` appended, a log-level class
  // (genesis, seal record, seal nudge) exactly for leaf 0 and the seal routes' entries, and never
  // an anomaly (a malformed record, or one of an unknown version or kind)
  val inv_reader = log.indices().forall(i =>
    (readAt(i) == CRecord iff log[i].route == RAddRecord) and
    ((readAt(i) == CGenesis or readAt(i) == CSealRecord or readAt(i) == CSealNudge) iff
      (i == 0 or log[i].route == RSeal or log[i].route == RNudge)) and
    not(readAt(i) == CMalformed or readAt(i) == CUnknownVersion or readAt(i) == CUnknownKind))

  // the seal scan reads only entries `/seal` appended; records are never counted and never alarm
  val inv_sealScan = log.indices().forall(i =>
    (scanned(i) implies log[i].route == RSeal) and
    (log[i].route == RAddRecord implies not(scanned(i))))

  // with SUBMIT_TOKEN unset, `/add-entry` appends nothing
  val inv_submitUnset = not(SUBMIT_SET) implies log.indices().forall(i => log[i].route != RAddEntry)

  val inv = and { inv_genesis, inv_sealRoutes, inv_records, inv_leak, inv_reader, inv_sealScan,
                  inv_submitUnset }

  // ---- reachability witnesses: each should be violated (a trace exists) ----
  // a record is appended and read as one
  val wit_record = not(log.indices().exists(i => readAt(i) == CRecord))
  // the adversary appends a record with a leaked token
  val wit_leakedRecord = not(log.indices().exists(i => log[i].route == RAddRecord and log[i].adv))
  // records of two writers, each in its own context
  val wit_twoWriters = not(log.indices().exists(i => log.indices().exists(j =>
    readAt(i) == CRecord and readAt(j) == CRecord and log[i].auth == "platform" and
    log[j].auth == "lab")))
  // a seal record, and a seal nudge
  val wit_seal = not(log.indices().exists(i => log[i].route == RSeal))
  val wit_nudge = not(log.indices().exists(i => log[i].route == RNudge))
  // the seal scan passes over a record before reaching a seal record
  val wit_sealAfterRecord = not(log.indices().exists(i => log.indices().exists(j =>
    i < j and log[i].route == RAddRecord and scanned(j))))
  // `records_open`: an opaque entry through `/add-entry`
  val wit_opaque = not(log.indices().exists(i => log[i].route == RAddEntry))
  // `records_open`: an entry past leaf 0 starting with a genesis format byte, read as `Other`
  // (leaf 0 is the genesis by index, not by its first byte)
  val wit_genesisLookalike = not(log.indices().exists(i => i > 0 and log[i].entry.head == GenesisFmt))
}

// Production: SUBMIT_TOKEN unset; the platform writer's token has leaked, and so has the token of
// `eve`, a writer that isn't configured
module records_closed {
  import recordsCore(SUBMIT_SET = false, LEAKED = Set("platform", "eve")).*

  pure val REC_A: Entry = { head: RecV1, writer: "platform", kind: AC1, context: "ctx-a", wf: true }
  pure val REC_B: Entry = { head: RecV1, writer: "lab", kind: AC1, context: "ctx-b", wf: true }

  // the platform records a commitment; the operator seals, then nudges: the reader reads a record,
  // a seal record and a nudge, and the seal scan reads only the seal record
  run productionTest =
    init.then(start)
      .then(addRecord(WriterTok("platform"), REC_A, false))
      .then(addRecord(WriterTok("lab"), REC_B, false))
      .then(seal(SealTok, false))
      .then(nudge(SealTok, false))
      .then(all {
        assert(readAt(0) == CGenesis and readAt(1) == CRecord and readAt(2) == CRecord and
               readAt(3) == CSealRecord and readAt(4) == CSealNudge and
               not(scanned(1)) and not(scanned(2)) and scanned(3) and not(scanned(4)) and inv),
        seal(SealTok, false),
      })

  // the adversary, with the leaked platform token, appends a well-formed platform record ...
  run leakTest =
    init.then(start)
      .then(addRecord(WriterTok("platform"), REC_A, true))
      .then(all { assert(log[1].adv and log[1].auth == "platform" and readAt(1) == CRecord and inv),
                  seal(SealTok, false) })
  // ... but no record naming another writer, nor one outside the platform's allowlists
  run leakOtherWriterTest = init.then(start)
    .then(addRecord(WriterTok("platform"), REC_B, true).fail())
  run leakForgedWriterTest = init.then(start)
    .then(addRecord(WriterTok("platform"), { ...REC_A, writer: "lab" }, true).fail())
  run leakOtherContextTest = init.then(start)
    .then(addRecord(WriterTok("platform"), { ...REC_A, context: "ctx-b" }, true).fail())
  // nor a record of a known kind outside the platform's kinds allowlist (`lab` may write it) ...
  run otherKnownKindTest = init.then(start)
    .then(addRecord(WriterTok("platform"), { ...REC_A, kind: AC2 }, false).fail())
  run labOtherKnownKindTest =
    init.then(start)
      .then(addRecord(WriterTok("lab"), { ...REC_B, kind: AC2 }, false))
      .then(all { assert(readAt(1) == CRecord and inv), seal(SealTok, false) })
  // ... and the token of a writer that isn't configured opens nothing, even for a record that is
  // in its allowlists
  run unconfiguredWriterTest = init.then(start)
    .then(addRecord(WriterTok("eve"), { ...REC_A, writer: "eve" }, true).fail())
  // nor a malformed record, one of another version, or one of an unknown kind (even one a writer
  // allowlists)
  run malformedTest = init.then(start)
    .then(addRecord(WriterTok("platform"), { ...REC_A, wf: false }, false).fail())
  run otherVersionTest = init.then(start)
    .then(addRecord(WriterTok("platform"), { ...REC_A, head: RecOther }, false).fail())
  run badVersionTest = init.then(start)
    .then(addRecord(WriterTok("platform"), { ...REC_A, head: RecBadVersion }, false).fail())
  run unknownKindTest = init.then(start)
    .then(addRecord(WriterTok("lab"), { ...REC_B, kind: FUTURE }, false).fail())
  run malformedKindTest = init.then(start)
    .then(addRecord(WriterTok("platform"), { ...REC_A, kind: MALFORMED_KIND }, false).fail())
  // nor a seal record or a nudge through `/add-record`
  run recordRouteSealTest = init.then(start)
    .then(addRecord(WriterTok("platform"), { ...REC_A, head: SealRec }, false).fail())
  // with SUBMIT_TOKEN unset, `/add-entry` refuses everything, even an opaque entry
  run submitUnsetTest = init.then(start)
    .then(addEntry(SubmitTok, { ...REC_A, head: Opaque }, true).fail())
  // a writer token opens neither `/add-entry` nor `/seal`; SEAL_TOKEN doesn't open `/add-record`
  run writerTokSealTest = init.then(start).then(seal(WriterTok("platform"), true).fail())
  run writerTokNudgeTest = init.then(start).then(nudge(WriterTok("platform"), true).fail())
  run sealTokRecordTest = init.then(start).then(addRecord(SealTok, REC_A, false).fail())
  run noCredSealTest = init.then(start).then(seal(NoCred, true).fail())
  // the genesis comes first, once
  run startOnceTest = init.then(start).then(start.fail())
  run genesisFirstTest = init.then(addRecord(WriterTok("platform"), REC_A, false).fail())
}

// SUBMIT_TOKEN set (and held by the adversary); the lab writer's token has leaked, and so has
// `eve`'s (a writer that isn't configured)
module records_open {
  import recordsCore(SUBMIT_SET = true, LEAKED = Set("lab", "eve")).*

  pure val REC_A: Entry = { head: RecV1, writer: "platform", kind: AC1, context: "ctx-a", wf: true }
  pure val OPAQUE: Entry = { head: Opaque, writer: "", kind: "", context: "", wf: false }

  // `/add-entry` appends an opaque entry and an entry starting with a genesis format byte: both
  // read as `Other`; the seal scan skips them
  run opaqueTest =
    init.then(start)
      .then(addEntry(SubmitTok, OPAQUE, true))
      .then(addEntry(SubmitTok, { ...OPAQUE, head: GenesisFmt }, true))
      .then(all { assert(readAt(1) == COther and readAt(2) == COther and not(scanned(2)) and inv),
                  seal(SealTok, false) })
  // `/add-entry` refuses every reserved prefix, a well-formed record included
  run addEntryRecordTest = init.then(start).then(addEntry(SubmitTok, REC_A, true).fail())
  run addEntryOtherVersionTest = init.then(start)
    .then(addEntry(SubmitTok, { ...REC_A, head: RecOther }, true).fail())
  run addEntryBadVersionTest = init.then(start)
    .then(addEntry(SubmitTok, { ...REC_A, head: RecBadVersion }, true).fail())
  run addEntrySealTest = init.then(start)
    .then(addEntry(SubmitTok, { ...OPAQUE, head: SealRec }, true).fail())
  run addEntryNudgeTest = init.then(start)
    .then(addEntry(SubmitTok, { ...OPAQUE, head: SealNudge }, true).fail())
  // SUBMIT_TOKEN opens neither `/add-record` nor `/seal`; a writer token doesn't open `/add-entry`
  run submitRecordTest = init.then(start).then(addRecord(SubmitTok, REC_A, true).fail())
  run submitSealTest = init.then(start).then(seal(SubmitTok, true).fail())
  run writerTokEntryTest = init.then(start).then(addEntry(WriterTok("lab"), OPAQUE, true).fail())
  run noCredEntryTest = init.then(start).then(addEntry(NoCred, OPAQUE, true).fail())
}
