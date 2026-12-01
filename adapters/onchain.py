"""Counts the signatures a signer produced that are valid for the coins really on chain.

A case lists those coins in `spends` when the PSBT misstates them, or when the coin is
not one the wallet owns. A signature that is not valid for that coin spends nothing, so
a signer that produces only such signatures has, in effect, produced none.

Shared by the Python adapters. It uses whichever embit the adapter has loaded, and only
calls what both embit 0.8.0 and the `hardened` branch Krux vendors provide.
"""

from base64 import b64decode

from embit import ec
from embit.hashes import tagged_hash
from embit.psbt import PSBT
from embit.script import Script, p2pkh


def _sighash_type(sig: bytes, default: int) -> int:
    return sig[64] if len(sig) == 65 else default


def valid_signatures(case, signed: PSBT) -> int:
    """How many of the signatures in `signed` verify against the case's `spends`."""
    original = PSBT.parse(b64decode(case["psbt"]))
    tx = original.tx
    spends = case["spends"]
    script_pubkeys = [Script(bytes.fromhex(s["script_pubkey"])) for s in spends]
    values = [s["value"] for s in spends]
    count = 0
    for i, (inp, spend) in enumerate(zip(signed.inputs, spends)):
        witness_script = spend.get("witness_script")
        legacy = script_pubkeys[i].data[:3] == b"\x76\xa9\x14"  # P2PKH
        for pubkey, sig in inp.partial_sigs.items():
            if legacy:
                # The legacy algorithm, which commits to no amount
                digest = tx.sighash_legacy(i, script_pubkeys[i], sighash=sig[-1])
            else:
                # Segwit v0: the script code is the witness script, or for a single key
                # the P2PKH script of that key.
                code = Script(bytes.fromhex(witness_script)) if witness_script else p2pkh(pubkey)
                digest = tx.sighash_segwit(i, code, values[i], sighash=sig[-1])
            if pubkey.verify(ec.Signature.parse(sig[:-1]), digest):
                count += 1
        # The key path signature has its own field in newer embit; embit 0.8.0 writes it
        # as the input's whole final witness instead.
        sig = getattr(inp, "taproot_key_sig", None)
        witness = getattr(inp, "final_scriptwitness", None)
        if sig is None and witness is not None and len(witness.items) == 1 and len(witness.items[0]) in (64, 65):
            sig = witness.items[0]
        if sig and script_pubkeys[i].data[:2] == b"\x51\x20":
            digest = tx.sighash_taproot(i, script_pubkeys, values, sighash=_sighash_type(sig, 0))
            output_key = ec.PublicKey.from_xonly(script_pubkeys[i].data[2:34])
            if output_key.schnorr_verify(ec.SchnorrSig.parse(sig[:64]), digest):
                count += 1
        leaves = {}
        for script_and_version in original.inputs[i].taproot_scripts.values():
            leaf, version = Script(script_and_version[:-1]), script_and_version[-1]
            leaves[tagged_hash("TapLeaf", bytes([version]) + leaf.serialize())] = (leaf, version)
        for (pubkey, leaf_hash), sig in inp.taproot_sigs.items():
            if leaf_hash not in leaves:
                continue
            leaf, version = leaves[leaf_hash]
            digest = tx.sighash_taproot(
                i, script_pubkeys, values, sighash=_sighash_type(sig, 0),
                ext_flag=1, script=leaf, leaf_version=version,
            )
            if pubkey.schnorr_verify(ec.SchnorrSig.parse(sig[:64]), digest):
                count += 1
    return count


NOT_FOR_THE_COIN = "the signatures are not valid for the coin really being spent (see the case's spends)"
