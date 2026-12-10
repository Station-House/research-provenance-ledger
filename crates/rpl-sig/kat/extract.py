#!/usr/bin/env python3
"""Extract the vendored known-answer vectors from NIST ACVP-Server JSON files.

Usage: extract.py ACVP_DIR OUT_DIR

ACVP_DIR holds the `internalProjection.json` files of
https://github.com/usnistgov/ACVP-Server/tree/COMMIT/gen-val/json-files/<NAME>/
saved as <NAME>.json, for the six NAMEs in SOURCES below. The output files are
plain `key = value` records (hex values), one record per test case, separated by
blank lines. Every value is copied verbatim from the ACVP file; nothing is
recomputed.
"""

import json
import sys

COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = "https://github.com/usnistgov/ACVP-Server/blob/" + COMMIT + "/gen-val/json-files/"

# (output file, ACVP name, [(tgId, [tcId, ...])], fields)
SOURCES = [
    ("ml-dsa-87-keygen.txt", "ML-DSA-keyGen-FIPS204", [(3, [51, 52])], ["seed", "pk"]),
    (
        "ml-dsa-87-siggen.txt",
        "ML-DSA-sigGen-FIPS204",
        [(5, [65, 66]), (17, [249, 247])],
        ["sk", "pk", "message", "context", "rnd", "signature"],
    ),
    (
        "ml-dsa-87-sigver.txt",
        "ML-DSA-sigVer-FIPS204",
        [(5, [63, 61, 64, 74, 70, 72, 66])],
        ["pk", "message", "context", "signature", "testPassed", "reason"],
    ),
    (
        "slh-dsa-keygen.txt",
        "SLH-DSA-keyGen-FIPS205",
        [(1, [1, 2]), (5, [41, 42]), (3, [21, 22])],
        ["skSeed", "skPrf", "pkSeed", "sk", "pk"],
    ),
    (
        "slh-dsa-siggen.txt",
        "SLH-DSA-sigGen-FIPS205",
        [(19, [160, 159]), (55, [474]), (21, [180, 182]), (57, [491]), (1, [4, 2]), (37, [319])],
        ["sk", "pk", "message", "context", "additionalRandomness", "signature"],
    ),
    (
        "slh-dsa-sigver.txt",
        "SLH-DSA-sigVer-FIPS205",
        [(19, [258, 266, 260, 256]), (21, [288, 283, 281]), (1, [1, 9, 7])],
        ["pk", "message", "context", "signature", "testPassed", "reason"],
    ),
]


def main(acvp_dir, out_dir):
    for out, name, picks, fields in SOURCES:
        with open(f"{acvp_dir}/{name}.json") as f:
            data = json.load(f)
        groups = {g["tgId"]: g for g in data["testGroups"]}
        lines = [
            f"# NIST ACVP-Server, {name}, internalProjection.json",
            f"# {BASE}{name}/internalProjection.json",
            "# Selected test cases, values verbatim. Extracted by extract.py.",
            "",
        ]
        for tg_id, tc_ids in picks:
            g = groups[tg_id]
            tests = {t["tcId"]: t for t in g["tests"]}
            for tc_id in tc_ids:
                t = tests[tc_id]
                lines.append(f"tgId = {tg_id}")
                lines.append(f"tcId = {tc_id}")
                lines.append(f"parameterSet = {g['parameterSet']}")
                for key in ("deterministic", "signatureInterface", "preHash"):
                    if key in g:
                        lines.append(f"{key} = {str(g[key]).lower()}")
                for key in fields:
                    if key in t:
                        v = t[key]
                        v = str(v).lower() if isinstance(v, bool) else v
                        lines.append(f"{key} = {v}".rstrip())
                lines.append("")
        with open(f"{out_dir}/{out}", "w") as f:
            f.write("\n".join(lines))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
