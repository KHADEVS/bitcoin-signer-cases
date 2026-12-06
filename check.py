"""Runs every case against a checkout of a signer and says what changed since the results
recorded here.

    python -I check.py seedsigner <seedsigner checkout>
    python -I check.py krux <krux checkout>

It runs the signer's adapters on the checkout: the PSBTs of cases/, the frame sequences
of qr-cases/, and every PSBT of cases/ again as an honest animation in each QR format.
Each outcome is graded as report.py and qr_report.py grade it, then compared with the
one recorded in results/ for the commit that results/targets.json names. A case is then
one of:

    pass        it passes
    known       it fails, and failed as badly in the record
    fixed       it passes, and failed in the record
    regression  it fails, and passed in the record, failed less badly, or has no record

"Changed" lists the cases whose grade is the same while the signer does something else
than recorded: another warning, another way to refuse.

The command ends with 0 when there is no regression and with 1 when there is one. With
--strict, a known failure ends with 1 too. It ends with 2 when an adapter could not run
at all, which says something about the adapter and nothing about the signer.

Run it in the signer's own Python environment, as the adapters (README, "Running").
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # report.py and qr_report.py: python -I leaves this directory out

import qr_report
import report

SIGNERS = {
    "seedsigner": {"target": "seedsigner-dev", "cases": "seedsigner_adapter.py", "qr": "seedsigner_qr.py"},
    "krux": {"target": "krux-develop", "cases": "krux_adapter.py", "qr": "krux_qr.py"},
}
FORMATS = {"base64": "plain base64", "pmofn": "pMofN", "bbqr": "BBQr", "ur": "UR"}
# How bad a grade is. A scan that only differs from the direct path is counted as a should-level failure.
RANK = {"pass": 0, "differs": 1, "should": 1, "must": 2, "baseline": 2}


class CouldNotRun(Exception):
    pass


def adapter(script, *args):
    """Runs one adapter in a process of its own and returns the results it prints."""
    child = subprocess.run([sys.executable, "-I", str(HERE / "adapters" / script), *map(str, args)],
                           capture_output=True, encoding="utf-8", errors="replace")
    if child.returncode != 0:
        last = (child.stderr.strip().splitlines() or ["no output"])[-1]
        raise CouldNotRun("%s: %s" % (script, last))
    return json.loads(child.stdout)


def recorded(directory: Path, name: str):
    path = directory / (name + ".json")
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def load(directory: str):
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted((HERE / directory).glob("*.json"))]


# Each of the three functions below returns {item: (grade, text)}. The grade is "pass", the
# level of the failure, or None when the signer was not asked: a wallet it cannot hold, a
# format it does not read, a module that is not installed.

def graded_cases(cases, results):
    graded = {}
    for case in cases:
        result = results.get(case["id"])
        if result is None:
            continue
        if result["verdict"] == "unsupported":
            graded[case["id"]] = (None, "wallet not supported")
            continue
        reference = results.get(case["as_cautious_as"]) if "as_cautious_as" in case else None
        passed, _ = report.grade(case, result, reference)
        graded[case["id"]] = ("pass" if passed else case["level"],
                              report.cell(case, result, reference).replace("**", ""))
    return graded


def graded_sequences(cases, results):
    graded = {}
    for case in cases:
        result = results.get(case["id"])
        if result is None:
            continue
        if result["outcome"] == "not run":
            graded[case["id"]] = (None, "not run")
        elif result["outcome"] == "not supported":
            graded[case["id"]] = (None, "format not supported")
        else:
            level, _ = qr_report.grade(case, result)
            graded[case["id"]] = (level, qr_report.cell(case, result).replace("**", ""))
    return graded


def graded_animations(cases, summary):
    graded = {}
    for fmt, outcome in summary.items():
        for case in cases:
            item = "%s as %s" % (case["id"], FORMATS.get(fmt, fmt))
            if isinstance(outcome, str):  # "not run" or "not supported", for the whole format
                graded[item] = (None, "format " + outcome if outcome == "not supported" else outcome)
            elif case["id"] in outcome["different"]:
                graded[item] = ("differs", "fail: not what the signer does with the same PSBT handed directly: %s"
                                % json.dumps(outcome["different"][case["id"]], sort_keys=True))
            else:
                graded[item] = ("pass", "pass: as when handed directly")
    return graded


def compare(now, before):
    """Sorts what was graded now into pass, known, fixed and regression, and lists what changed."""
    sorted_out = {"pass": [], "known": [], "fixed": [], "regression": [], "changed": [], "not asked": []}
    for item, (grade, text) in now.items():
        old_grade, old_text = before.get(item, (None, None))
        line = (item, text, old_text)
        if grade is None:
            sorted_out["not asked"].append(line)
            continue
        rank, old_rank = RANK[grade], RANK[old_grade] if old_grade is not None else 0
        if rank == 0:
            status = "fixed" if old_rank else "pass"
        else:
            status = "known" if rank <= old_rank else "regression"
        sorted_out[status].append(line)
        if status in ("pass", "known") and old_text is not None and old_text != text:
            sorted_out["changed"].append(line)
    return sorted_out


def commit_of(checkout: Path):
    try:
        child = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True)
    except OSError:
        return None
    return child.stdout.strip()[:10] if child.returncode == 0 else None


def main():
    parser = argparse.ArgumentParser(description="Run every case against a checkout of a signer.")
    parser.add_argument("signer", choices=sorted(SIGNERS))
    parser.add_argument("checkout", type=Path, help="the signer's repository, at the commit to check")
    parser.add_argument("--strict", action="store_true", help="a known failure fails the check too")
    parser.add_argument("--results", type=Path, default=HERE / "results",
                        help="the recorded results to compare with (default: results/)")
    args = parser.parse_args()
    signer, checkout = SIGNERS[args.signer], args.checkout.resolve()
    target = signer["target"]

    cases = load("cases")
    sections = []
    try:
        direct = adapter(signer["cases"], checkout, HERE / "cases")
        sections.append(("cases/", graded_cases(cases, direct), graded_cases(cases, recorded(args.results, target))))
        if (HERE / "qr-cases").is_dir() and "qr" in signer:
            sequences = load("qr-cases")
            scanned = adapter(signer["qr"], checkout, HERE / "qr-cases")
            sections.append(("qr-cases/", graded_sequences(sequences, scanned),
                             graded_sequences(sequences, recorded(args.results, "qr-" + target))))
            with tempfile.TemporaryDirectory() as tmp:
                # The animations are compared with what this checkout does with the PSBT itself
                path = Path(tmp) / "direct.json"
                path.write_text(json.dumps(direct), encoding="utf-8")
                animated = adapter(signer["qr"], "--corpus", checkout, HERE / "cases", path)
            sections.append(("cases/ as QR animations", graded_animations(cases, animated),
                             graded_animations(cases, recorded(args.results, "qr-corpus-" + target))))
    except CouldNotRun as e:
        print("The check could not run: %s" % e)
        print("This is no result about the signer. Look at the path and the Python environment first, then at "
              "the adapter: it follows the signer's code closely and has to follow it when that code moves.")
        return 2

    targets = json.loads((HERE / "results" / "targets.json").read_text(encoding="utf-8"))
    pinned = next(t for t in targets if t["name"] == target)
    print("%s at %s. The results compared with were recorded at %s." % (
        pinned["repo"], commit_of(checkout) or "an unknown commit", pinned["commit"][:10]))
    print()

    totals = {"known": 0, "regression": 0}
    details = {"regression": [], "fixed": [], "changed": [], "known": []}
    for name, now, before in sections:
        s = compare(now, before)
        ran = len(now) - len(s["not asked"])
        parts = ["%d pass" % (len(s["pass"]) + len(s["fixed"]))]
        for status, one, many in (("known", "known failure", "known failures"),
                                  ("regression", "REGRESSION", "REGRESSIONS"),
                                  ("fixed", "of the passes is a fix", "of the passes are fixes")):
            if s[status]:
                parts.append("%d %s" % (len(s[status]), one if len(s[status]) == 1 else many))
        line = "%-24s %3d run: %s" % (name, ran, ", ".join(parts))
        if s["not asked"]:
            reasons = sorted({text for _, text, _ in s["not asked"]})
            line += "; %d left out (%s)" % (len(s["not asked"]), ", ".join(reasons))
        print(line)
        for status in details:
            details[status] += s[status]
        totals["known"] += len(s["known"])
        totals["regression"] += len(s["regression"])

    headings = {"regression": "Regressions", "fixed": "Fixed since the record",
                "changed": "Same grade, other behaviour than recorded", "known": "Known failures"}
    for status, heading in headings.items():
        if not details[status]:
            continue
        print()
        print(heading)
        for item, text, old_text in details[status]:
            print("  %s" % item)
            print("      now:      %s" % text)
            if status != "known":
                print("      recorded: %s" % (old_text or "nothing"))

    print()
    if totals["regression"]:
        print("FAILED: %d regression%s, listed above." % (totals["regression"], "" if totals["regression"] == 1 else "s"))
        return 1
    if args.strict and totals["known"]:
        print("FAILED (--strict): %d known failure%s." % (totals["known"], "" if totals["known"] == 1 else "s"))
        return 1
    print("OK: no case fails that passed in the record.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
