"""Runs every case through Krux's own PSBT code and prints what the device does.

Krux is MicroPython firmware. Its hardware modules are replaced with the same stand-ins
Krux's own test suite uses (tests/conftest.py, tests/shared_mocks.py), and embit is
the copy Krux vendors. The adapter then follows Home.sign_psbt() in
src/krux/pages/home_pages/home.py: PSBTSigner (any exception is a refusal before
review), the warnings shown before the review, the review totals from outputs(), then
sign().

Usage: python -I adapters/krux_adapter.py <krux checkout> <cases dir>
"""

import json
import random
import sys
import time
import types
from base64 import b64decode
from pathlib import Path
from unittest import mock

FEE_WARNING_PERCENT = 10.0  # Home._fees_psbt_warn


def install_stand_ins(checkout: Path):
    sys.path.insert(0, str(checkout / "vendor" / "embit" / "src"))
    sys.path.insert(0, str(checkout / "src"))
    sys.path.insert(0, str(checkout))

    try:
        from embit.util import secp256k1
    except ImportError as e:
        if type(e).__name__ != "Libsecp256k1NotAvailable":
            raise
        # embit's own message ends with a line about MicroPython, and check.py shows the last line
        sys.exit("embit, as this checkout of Krux pins it, needs libsecp256k1 and could not load it. "
                 "Build it first: `uv run poe secp256k1-build` in the checkout (README, \"Running\").")
    from tests import shared_mocks as sm

    # The native BC-UR extension is only reached for UR input. The cases of cases/ are
    # raw bytes and run without it; the QR cases use it when it is installed.
    try:
        import uUR as uur
    except ImportError:
        uur = types.ModuleType("uUR")

        class UR:
            pass

        uur.UR = UR
        uur.Types = mock.MagicMock()

    stand_ins = {
        "uUR": uur,
        "qrcode": mock.MagicMock(encode_to_string=sm.encode_to_string, encode=sm.encode),
        "secp256k1": mock.MagicMock(wraps=secp256k1),
        "urandom": random,
        "flash": mock.MagicMock(),
        "machine": mock.MagicMock(),
        "sensor": mock.MagicMock(),
        "lcd": mock.MagicMock(),
        "Maix": mock.MagicMock(),
        "fpioa_manager": mock.MagicMock(),
        "pmu": mock.MagicMock(),
        "image": mock.MagicMock(),
        "ucryptolib": mock.MagicMock(),
        "shannon": mock.MagicMock(),
        "uos": mock.MagicMock(statvfs=sm.statvfs),
        "deflate": mock.MagicMock(DeflateIO=sm.DeflateIO),
        "uhashlib_hw": mock.MagicMock(),
        "base32": mock.MagicMock(decode=sm.base32_decode, encode=sm.base32_encode),
        "base43": mock.MagicMock(decode=sm.base43_decode, encode=sm.base43_encode),
        "ujson": json,
        "board": sm.board_m5stickv(),
    }
    sys.modules.update(stand_ins)
    time.sleep_ms = lambda *_: None
    time.ticks_ms = lambda: 1
    sys.print_exception = lambda *_: None


def run_case(case, k, scanned=None, loaded=None):
    """`scanned` is what a QR scan returned, the data and its format, when the device
    did not read the case's own PSBT. `loaded` is called with the PSBTSigner once Krux
    has parsed the transaction."""
    descriptor = case["wallet"].get("descriptor")
    policy = {"multisig": k.TYPE_MULTISIG, "miniscript": k.TYPE_MINISCRIPT}.get(
        case["wallet"].get("policy"), k.TYPE_SINGLESIG
    )
    wallet = k.Wallet(
        k.Key(
            case["wallet"]["mnemonic"],
            policy,
            k.NETWORKS["test" if case["wallet"]["network"] == "testnet" else "main"],
            script_type=case["wallet"]["script_type"],
            derivation=case["wallet"]["account"],
        )
    )
    if descriptor:
        # The multisig or miniscript wallet the user loaded beforehand
        try:
            wallet.load(descriptor, k.FORMAT_NONE)
        except Exception as e:
            return {"verdict": "unsupported", "stage": "wallet",
                    "detail": "the descriptor does not load: %s: %s" % (type(e).__name__, e)}
    data, qr_format = scanned or (b64decode(case["psbt"]), k.FORMAT_NONE)
    try:
        signer = k.PSBTSigner(wallet, data, qr_format)
    except Exception as e:
        return {"verdict": "refuse", "stage": "load", "detail": "%s: %s" % (type(e).__name__, e)}
    if loaded:
        loaded(signer)

    warnings = []
    try:
        if signer.path_mismatch():
            warnings.append("path_mismatch")
        if wallet.key.fingerprint != b"\x00\x00\x00\x00" and signer.fill_zero_fingerprint():
            warnings.append("fingerprint_unset")

        # Record how outputs() classifies each output, so the totals below are the ones
        # the review screens are built from.
        classified = []
        original = signer._classify_output

        def recording(out_policy, out):
            kind = original(out_policy, out)
            classified.append(kind)
            return kind

        signer._classify_output = recording
        _, fee_percent = signer.outputs()
    except Exception as e:
        return {"verdict": "refuse", "stage": "review", "detail": "%s: %s" % (type(e).__name__, e)}

    if signer.unverified_input_amounts():
        warnings.append("unverified_input_amounts")
    # Home._distant_index_psbt_warn, in Krux since krux#1000: an own output whose address
    # index is far above the inputs'. Older commits have no such list.
    if getattr(signer, "distant_paths", None):
        warnings.append("distant_address_index")
    if fee_percent >= FEE_WARNING_PERCENT:
        warnings.append("high_fee")

    vout = signer.psbt.tx.vout
    inputs = sum(inp.utxo.value for inp in signer.psbt.inputs)
    spend = sum(o.value for o, kind in zip(vout, classified) if kind == k.SPEND)
    change = sum(o.value for o, kind in zip(vout, classified) if kind != k.SPEND)
    shown = {"inputs": inputs, "spend": spend, "change": change, "fee": inputs - sum(o.value for o in vout)}

    try:
        signer.sign()
    except Exception as e:
        return {"verdict": "no-signature", "stage": "signing", "detail": "%s: %s" % (type(e).__name__, e),
                "warnings": warnings, "shown": shown}
    if "spends" in case and onchain.valid_signatures(case, signer.psbt) == 0:
        return {"verdict": "no-signature", "stage": "signing", "detail": onchain.NOT_FOR_THE_COIN,
                "warnings": warnings, "shown": shown}

    return {"verdict": "warn" if warnings else "sign", "stage": "signed", "warnings": warnings, "shown": shown}


def load(checkout: Path):
    """Imports Krux's code from the checkout. Returns `run(case, scanned=None, loaded=None)`."""
    install_stand_ins(checkout)
    sys.path.insert(0, str(Path(__file__).resolve().parent))  # onchain.py, next to this file

    global onchain
    import onchain
    from embit.networks import NETWORKS
    from krux.key import TYPE_MINISCRIPT, TYPE_MULTISIG, TYPE_SINGLESIG, Key
    from krux.psbt import SPEND, PSBTSigner
    from krux.qr import FORMAT_NONE
    from krux.wallet import Wallet

    k = types.SimpleNamespace(NETWORKS=NETWORKS, TYPE_SINGLESIG=TYPE_SINGLESIG, TYPE_MULTISIG=TYPE_MULTISIG,
                              TYPE_MINISCRIPT=TYPE_MINISCRIPT, Key=Key, SPEND=SPEND,
                              PSBTSigner=PSBTSigner, FORMAT_NONE=FORMAT_NONE, Wallet=Wallet)
    return lambda case, scanned=None, loaded=None: run_case(case, k, scanned, loaded)


def main():
    checkout, cases_dir = Path(sys.argv[1]), Path(sys.argv[2])
    run = load(checkout)
    results = {}
    for path in sorted(cases_dir.glob("*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        results[case["id"]] = run(case)
    sys.stdout.reconfigure(newline="\n")
    json.dump(results, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
