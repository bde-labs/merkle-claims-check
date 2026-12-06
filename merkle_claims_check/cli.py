import json
import sys
from typing import Any, Dict, List

from .checks import check_allocation, check_leaf_scheme, check_proofs, check_root
from .keccak import self_test
from .load import load_file
from .model import Doc, Finding, InputError

NL = chr(10)


def audit(doc: Doc) -> Dict[str, Any]:
    findings: List[Finding] = []
    root_findings, root_ok = check_root(doc)
    proof_findings, proofs_ok = check_proofs(doc)
    findings += root_findings + proof_findings + check_allocation(doc) + check_leaf_scheme(doc)
    amounts = [e.amount for e in doc.entries if e.amount is not None]
    summary = {
        "leaves": len(doc.entries),
        "root_ok": root_ok,
        "proofs_ok": proofs_ok,
        "proofs_total": len(doc.proofs),
        "sum": sum(amounts) if amounts else None,
        "stated_total": doc.stated_total,
    }
    return {"file": doc.path, "summary": summary, "findings": findings}


def summary_line(r: Dict[str, Any]) -> str:
    s = r["summary"]
    return (
        r["file"] + ":file summary: leaves=" + str(s["leaves"]) + " root=" + ("ok" if s["root_ok"] else "bad")
        + " proofs=" + str(s["proofs_ok"]) + "/" + str(s["proofs_total"]) + " sum=" + str(s["sum"])
        + " stated_total=" + str(s["stated_total"])
    )


def main(argv: List[str]) -> int:
    as_json = False
    paths: List[str] = []
    for a in argv:
        if a == "--json" and not as_json:
            as_json = True
        elif a.startswith("--") or not a:
            sys.stderr.write("error: expected [--json] FILE..." + NL)
            return 2
        else:
            paths.append(a)
    if not paths:
        sys.stderr.write("error: expected [--json] FILE..." + NL)
        return 2
    if not self_test():
        sys.stderr.write("error: keccak self-test failed" + NL)
        return 2
    results = []
    for p in paths:
        try:
            results.append(audit(load_file(p)))
        except InputError as exc:
            sys.stderr.write("error: " + p + ": " + str(exc) + NL)
            return 2
    errors = sum(1 for r in results for f in r["findings"] if f.severity == "error")
    warnings = sum(1 for r in results for f in r["findings"] if f.severity == "warning")
    if as_json:
        shown = [
            {"file": r["file"], "summary": r["summary"], "findings": [vars(f) for f in r["findings"]]}
            for r in results
        ]
        print(json.dumps({"files": shown, "errors": errors, "warnings": warnings}, sort_keys=True))
    else:
        for r in results:
            for f in r["findings"]:
                print(r["file"] + ":" + f.locator + " " + f.check + " " + f.severity + ": " + f.message)
            print(summary_line(r))
        print("files: " + str(len(results)) + ", errors: " + str(errors) + ", warnings: " + str(warnings))
    return 1 if errors else 0


def main_cli() -> int:
    import sys
    return main(sys.argv[1:])
