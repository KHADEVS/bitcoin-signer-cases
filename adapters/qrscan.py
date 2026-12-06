"""What the QR adapters share: one process per case, a time limit, the memory a scan
asks for, and the name of the transaction that came out of it.

Each case runs in a process of its own because these sequences are written to make a
decoder misbehave. One that never answers, or that fills the memory, must not take the
other cases with it, and both are results to record.

A scan ends in one of these ways:

    complete    the signer has a transaction; `payload` says which of the case's
                payloads it is, or "other" when it is none of them
    incomplete  the frames are over and the signer is still waiting for more
    stopped     the signer left the scan with an error
    hangs       no answer within TIME_LIMIT

`memory` is added when the scan asked for more than MEMORY_LIMIT. No case holds more than
10 kB of frames, so a scan that needs more took the size from a number written in a
frame. The amount measured is printed on the error output; it depends on the host, so it
is not part of the result.

With --corpus, the adapters also send every case of cases/ through each format, as an
honest animation, and compare what the signer does with what it did when handed the same
PSBT directly: the results of report.py are meant to hold whichever way the transaction
comes in.
"""

import base64
import json
import subprocess
import sys
import tracemalloc
from pathlib import Path

TIME_LIMIT = 30          # seconds; scanning any of these sequences takes a fraction of one
MEMORY_LIMIT = 32 << 20  # bytes


def measured(scan, case):
    """Runs the scan and returns its result with the memory it asked for, in bytes.

    Where the system reports it, that is the growth of the process's peak resident
    memory, which also counts what a C extension allocates. Elsewhere (Windows) it is
    the peak of what Python's own allocator handed out."""
    try:
        import resource
    except ImportError:
        tracemalloc.start()
        result = scan(case)
        return result, tracemalloc.get_traced_memory()[1]
    peak = lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024  # kB on Linux
    before = peak()
    result = scan(case)
    return result, peak() - before


def payload_name(case, serialized: bytes, parse) -> str:
    """Names the transaction the signer ended with. Both sides are compared as the
    signer's own PSBT code writes them back."""
    for name, b64 in case["payloads"].items():
        if parse(base64.b64decode(b64)).serialize() == serialized:
            return name
    return "other"


def corpus_case(case):
    """The case of cases/ whose wallet signs this transaction."""
    path = Path(__file__).resolve().parent.parent / "cases" / (case["wallet_of"] + ".json")
    return json.loads(path.read_text(encoding="utf-8"))


MEASURE = "asked for"  # marks the line of the error output that gives the memory measured


def _quiet():
    """Keeps the output for the results: whatever the signer's code prints goes to the
    error output."""
    out, sys.stdout = sys.stdout, sys.stderr
    return out


def _one(prepare, checkout: Path, case_path: Path):
    out = _quiet()
    case = json.loads(case_path.read_text(encoding="utf-8"))
    result, asked = measured(prepare(checkout), case)
    if asked > MEMORY_LIMIT:
        result["memory"] = "over %d MiB" % (MEMORY_LIMIT >> 20)
        print("%s: %s %d MiB" % (case["id"], MEASURE, asked >> 20), file=sys.stderr)
    json.dump(result, out)


def _corpus(prepare, checkout: Path, cases_dir: Path, direct_path: Path):
    out = _quiet()
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "gen"))
    import qr  # gen/qr.py, the frame writers

    writers = {
        "base64": lambda psbt: [base64.b64encode(psbt).decode()],
        "pmofn": lambda psbt: qr.pmofn_frames(psbt, 120),
        "bbqr": lambda psbt: qr.bbqr_frames(psbt, "Z", size=240),
        "ur": qr.ur_late_join,  # without the first fragment, so that mixed frames are needed
    }
    scan = prepare(checkout)
    direct = json.loads(direct_path.read_text(encoding="utf-8"))
    cases = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(cases_dir.glob("*.json"))]
    summary = {}
    for name, write in writers.items():
        different = {}
        for case in cases:
            expected = direct[case["id"]]
            got = scan({"format": name, "frames": write(base64.b64decode(case["psbt"])),
                        "payloads": {"a": case["psbt"]}, "wallet_of": case["id"]})
            if got["outcome"] in ("not run", "not supported"):
                different = got["outcome"]
                break
            # A PSBT the signer refuses to load never reaches a review
            refused_at_load = (got["outcome"] == "stopped" and expected.get("stage") == "load"
                               and got["detail"] == "Error: " + expected["detail"])
            if not refused_at_load and got != {"outcome": "complete", "payload": "a", "review": expected}:
                different[case["id"]] = got
        summary[name] = different if isinstance(different, str) else {"cases": len(cases), "different": different}
    out.reconfigure(newline="\n")
    json.dump(summary, out, indent=2)
    out.write("\n")


def main(prepare, script: str):
    """`prepare(checkout)` loads the signer's code and returns `scan(case) -> result`."""
    if sys.argv[1] == "--one":
        return _one(prepare, Path(sys.argv[2]), Path(sys.argv[3]))
    if sys.argv[1] == "--corpus":
        return _corpus(prepare, Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]))

    checkout, cases_dir = Path(sys.argv[1]), Path(sys.argv[2])
    results = {}
    for path in sorted(cases_dir.glob("*.json")):
        case_id = path.stem
        try:
            child = subprocess.run([sys.executable, "-I", script, "--one", str(checkout), str(path)],
                                   capture_output=True, text=True, timeout=TIME_LIMIT)
        except subprocess.TimeoutExpired:
            results[case_id] = {"outcome": "hangs", "detail": "no answer after %d s" % TIME_LIMIT}
            continue
        if child.returncode != 0:
            last = (child.stderr.strip().splitlines() or ["no output"])[-1]
            raise SystemExit("%s: the adapter itself failed: %s" % (case_id, last))
        sys.stderr.write("".join(line for line in child.stderr.splitlines(True) if MEASURE in line))
        results[case_id] = json.loads(child.stdout)
    sys.stdout.reconfigure(newline="\n")
    json.dump(results, sys.stdout, indent=2)
    print()
