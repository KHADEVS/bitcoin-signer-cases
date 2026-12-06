"""Runs every case through SeedSigner's own PSBT code and prints what the device does.

The adapter follows the path of the signing flow in seedsigner/views/psbt_views.py:
the fingerprint check that picks the seed, PSBTParser (any exception there is a
refusal before review), the review totals and warnings, the check of the multisig
descriptor the change screens ask for, then sign_with() and the signature count the
flow uses to decide whether signing did anything.

Usage: python -I adapters/seedsigner_adapter.py <seedsigner checkout> <cases dir>
Needs the embit version SeedSigner pins in requirements.txt.
"""

import json
import sys
from base64 import b64decode
from pathlib import Path


def default_parser_options():
    """PSBTParser arguments that a setting turns on, as the device ships them.

    PSBTOverviewView passes a DerivationPathValidator to the parser when the "Validate
    derivations" setting is on, which is its default where the setting exists.
    """
    from seedsigner.models.settings_definition import SettingsConstants, SettingsDefinition

    setting = getattr(SettingsConstants, "SETTING__VALIDATE_DERIVATIONS", None)
    if setting is None:
        return {}
    if SettingsDefinition.get_settings_entry(setting).default_value != SettingsConstants.OPTION__ENABLED:
        return {}
    from seedsigner.models.derivation_path_validator import DerivationPathValidator

    return {"derivation_path_validator": DerivationPathValidator()}


def run_case(case, PSBT, PSBTParser, Seed, network, psbt=None):
    """`psbt` is the transaction the device has in hand when it did not read the case's
    own, as after a QR scan."""
    if "descriptor" in case["wallet"]:
        from embit.descriptor import Descriptor

        # The wallet descriptor is loaded by scanning it; seedsigner/views/scan_views.py
        # accepts only basic multisig descriptors and shows "not yet implemented" otherwise.
        descriptor = Descriptor.from_string(case["wallet"]["descriptor"])
        if not descriptor.is_basic_multisig:
            return {"verdict": "unsupported", "stage": "wallet",
                    "detail": "SeedSigner loads only basic multisig descriptors"}
        # Since SeedSigner#1087, a loaded descriptor must also be sortedmulti() with every
        # key ending in /{0,1}/*, or it is dropped and no address is checked against it.
        is_supported = getattr(embit_utils, "is_supported_multisig_descriptor", None)
        if is_supported is not None and not is_supported(descriptor):
            return {"verdict": "unsupported", "stage": "wallet",
                    "detail": "SeedSigner verifies only sortedmulti() descriptors with /{0,1}/* keys"}
    if psbt is None:
        psbt = PSBT.parse(b64decode(case["psbt"]))
    seed = Seed(case["wallet"]["mnemonic"].split())

    if not PSBTParser.has_matching_input_fingerprint(psbt=psbt, seed=seed, network=network):
        return {"verdict": "refuse", "stage": "seed selection", "detail": "no input matches the seed"}

    try:
        parser = PSBTParser(p=psbt, seed=seed, network=network, **default_parser_options())
    except Exception as e:  # the flow routes every parser error to an error screen
        return {"verdict": "refuse", "stage": "review", "detail": "%s: %s" % (type(e).__name__, e)}

    # Value burned in OP_RETURN outputs leaves the wallet too, so it counts as spent.
    # Newer code totals it separately as burn_amount; older code counts it nowhere.
    burn = getattr(parser, "burn_amount", 0)
    shown = {
        "inputs": parser.verified_input_amount,
        "spend": parser.spend_amount + burn,
        "change": parser.change_amount,
        "fee": parser.fee_amount,
    }
    if burn:
        shown["burn"] = burn
    payloads = parser.op_return_data
    if payloads:
        payloads = payloads if isinstance(payloads, list) else [payloads]
        shown["op_return"] = [p.hex() for p in payloads]
    warnings = list(parser.warnings)

    if "descriptor" in case["wallet"] and parser.num_change_outputs:
        # The change screens ask for the descriptor, so it is loaded only when there is
        # change. Since SeedSigner#1087, VerifyMultisigWalletDescriptorView checks it
        # against the inputs this seed owns, then against every change output, and on a
        # mismatch offers only to discard the transaction. Before, each change screen
        # (PSBTChangeDetailsView) checked its own output and ended the flow on a mismatch.
        if hasattr(parser, "verify_multisig_descriptor"):
            try:
                parser.verify_multisig_descriptor(descriptor)
            except Exception as e:
                detail = type(e).__name__
                if str(e):
                    detail += ": %s" % e
                elif hasattr(e, "change_num"):
                    detail += ": change output %d" % e.change_num
                return {"verdict": "refuse", "stage": "change review", "detail": detail,
                        "warnings": warnings, "shown": shown}
        else:
            for n in range(parser.num_change_outputs):
                if not parser.verify_multisig_output(descriptor, change_num=n):
                    return {"verdict": "refuse", "stage": "change review",
                            "detail": "change output %d does not belong to the loaded descriptor" % n,
                            "warnings": warnings, "shown": shown}

    before = PSBTParser.sig_count(psbt)
    try:
        psbt.sign_with(parser.root)
    except Exception as e:
        return {"verdict": "no-signature", "stage": "signing", "detail": "%s: %s" % (type(e).__name__, e),
                "warnings": warnings, "shown": shown}
    if PSBTParser.sig_count(PSBTParser.trim(psbt)) == before:
        return {"verdict": "no-signature", "stage": "signing", "detail": "sign_with added no signature",
                "warnings": warnings, "shown": shown}
    if "spends" in case and onchain.valid_signatures(case, psbt) == 0:
        return {"verdict": "no-signature", "stage": "signing", "detail": onchain.NOT_FOR_THE_COIN,
                "warnings": warnings, "shown": shown}

    return {"verdict": "warn" if warnings else "sign", "stage": "signed", "warnings": warnings, "shown": shown}


def load(checkout: Path):
    """Imports SeedSigner's code from the checkout. Returns `run(case, psbt=None)`."""
    sys.path.insert(0, str(checkout / "src"))
    sys.path.insert(0, str(Path(__file__).resolve().parent))  # onchain.py, next to this file

    global onchain, embit_utils
    import onchain
    from embit.psbt import PSBT
    from seedsigner.helpers import embit_utils
    from seedsigner.models.psbt_parser import PSBTParser
    from seedsigner.models.seed import Seed
    from seedsigner.models.settings_definition import SettingsConstants

    networks = {"testnet": SettingsConstants.TESTNET, "mainnet": SettingsConstants.MAINNET}
    return lambda case, psbt=None: run_case(case, PSBT, PSBTParser, Seed, networks[case["wallet"]["network"]], psbt)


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
