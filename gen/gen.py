"""Writes every case under cases/ from scratch.

Each case is a PSBT built the way a hostile coordinator would build it, plus what an
honest review screen would show and what a signer is expected to do with it. The
output is deterministic: the same embit version always writes the same files, which
CI checks.

Usage: python gen/gen.py [cases_dir]
"""

import json
import sys
from base64 import b64encode
from hashlib import sha256
from pathlib import Path

from embit import bip32, bip39
from embit.ec import PublicKey
from embit.hashes import tagged_hash
from embit.networks import NETWORKS
from embit.psbt import PSBT, DerivationPath
from embit.descriptor import Descriptor
from embit.descriptor.checksum import add_checksum
from embit.script import Script, multisig, p2pkh, p2tr, p2wpkh, p2wsh
from embit.transaction import Transaction, TransactionInput, TransactionOutput

# The BIP-39 test mnemonic. Every case is on testnet.
MNEMONIC = "abandon " * 11 + "about"
NETWORK = NETWORKS["test"]

ROOT = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(MNEMONIC), version=NETWORK["xprv"])
FINGERPRINT = ROOT.my_fingerprint

# Someone else's wallet: the attacker, or just the recipient.
FOREIGN = bip32.HDKey.from_seed(
    sha256(b"bitcoin-signer-cases: foreign wallet").digest(), version=NETWORK["xprv"]
)

ACCOUNTS = {
    "p2pkh": "m/44h/1h/0h",
    "p2wpkh": "m/84h/1h/0h",
    "p2tr": "m/86h/1h/0h",
    "p2wsh": "m/48h/1h/0h/2h",
}

SIGHASH_TYPES = {"none": 0x02, "single-anyonecanpay": 0x83}

COIN = 1_000_000  # each coin being spent, in sats
SEND = 600_000
FEE = 10_000
CHANGE = COIN - SEND - FEE


def pub(path: str) -> PublicKey:
    return ROOT.derive(path).key.get_public_key()


def der(path: str) -> DerivationPath:
    return DerivationPath(FINGERPRINT, bip32.parse_path(path))


def foreign_pub(index: int) -> PublicKey:
    return FOREIGN.derive("m/84h/1h/0h/0/%d" % index).key.get_public_key()


def script_for(script_type: str, key: PublicKey) -> Script:
    return {"p2pkh": p2pkh, "p2wpkh": p2wpkh, "p2tr": p2tr}[script_type](key)


def prev_tx(tag: str, outputs) -> Transaction:
    """A made-up funding transaction. Its only input points at a tag-derived txid."""
    vin = [TransactionInput(sha256(tag.encode()).digest(), 0)]
    return Transaction(version=2, vin=vin, vout=outputs, locktime=0)


class Coin:
    """One of our coins: where it sits and the transaction that created it."""

    def __init__(self, tag, script_type, path, value=COIN):
        self.script_type = script_type
        self.path = path
        self.key = pub(path)
        self.output = TransactionOutput(value, script_for(script_type, self.key))
        self.tx = prev_tx(tag, [self.output])


def build(coins, outputs, *, prev_tx_mode="always"):
    """Spends `coins` to `outputs`, filling in what an honest coordinator would.

    prev_tx_mode: "always" attaches the funding transaction to every input, "legacy"
    only to legacy inputs, "never" to none (taproot never needs it).
    """
    vin = [TransactionInput(c.tx.txid(), 0, sequence=0xFFFFFFFD) for c in coins]
    vout = [TransactionOutput(value, spk) for spk, value, _ in outputs]
    psbt = PSBT(Transaction(version=2, vin=vin, vout=vout, locktime=0))
    for inp, c in zip(psbt.inputs, coins):
        if c.script_type != "p2pkh":
            inp.witness_utxo = c.output
        attach = prev_tx_mode == "always" or (
            prev_tx_mode == "legacy" and c.script_type == "p2pkh"
        )
        if attach:
            inp.non_witness_utxo = c.tx
        if c.script_type == "p2tr":
            inp.taproot_internal_key = c.key
            inp.taproot_bip32_derivations[c.key] = ([], der(c.path))
        else:
            inp.bip32_derivations[c.key] = der(c.path)
    claim_outputs(psbt, outputs)
    return psbt


def claim_outputs(psbt, outputs):
    """Fills in the derivations an honest coordinator gives for our own outputs."""
    for out, (_, _, claim) in zip(psbt.outputs, outputs):
        if claim is None:
            continue
        kind, key, path = claim
        if kind == "p2tr":
            out.taproot_internal_key = key
            out.taproot_bip32_derivations[key] = ([], der(path))
        else:
            out.bip32_derivations[key] = der(path)


def change_to(script_type, path):
    key = pub(path)
    return (script_for(script_type, key), CHANGE, (script_type, key, path))


def send_to_foreign(value=SEND, index=0):
    return (p2wpkh(foreign_pub(index)), value, None)


def truth(inputs, spend, change):
    return {"inputs": inputs, "spend": spend, "change": change, "fee": inputs - spend - change}


CASES = []


def case(id, cls, title, level, acceptable, script_type, psbt, honest, attack, rule, refs, descriptor=None,
         also_safe=None, spends=None, as_cautious_as=None, account=None, policy=None):
    """`also_safe` lists other outcomes that pass, as (verdict, view), (verdict, view,
    sighashes) or (verdict, view, sighashes or None, warning): a signer that does not
    recognise an output as its own and shows it as a spend is not hiding anything, one
    that signs with SIGHASH_ALL whatever the PSBT asks for leaves the outputs nothing to be
    changed by, and one whose warning names the problem has told the user.

    `spends` lists, input by input, the coins really on chain as (output, witness script
    or None). It is given when the PSBT misstates them, or when the coin is not one the
    wallet owns: a signature then counts only if it is valid for that coin.

    `as_cautious_as` names the case this one varies: a verdict at least as cautious as the
    signer's own on that case passes too.

    `account` is our key's account path when it is not the script type's usual one, and
    `policy` says "miniscript" for a descriptor that is not a plain multisig."""
    wallet = {
        "mnemonic": MNEMONIC,
        "network": "testnet",
        "script_type": script_type,
        "account": account or ACCOUNTS[script_type],
    }
    if descriptor is not None:
        # A multisig or miniscript wallet: the descriptor the user loaded on the device
        wallet["descriptor"] = descriptor
        wallet["policy"] = policy or "multisig"
    if level != "baseline":
        # Refusing, or producing no signature that fits the PSBT, is always safe
        acceptable = acceptable + [v for v in ("refuse", "no-signature") if v not in acceptable]
    entry = {
        "id": id,
        "class": cls,
        "title": title,
        "level": level,
        "acceptable": acceptable,
        "wallet": wallet,
        "psbt": b64encode(psbt.serialize()).decode(),
        "honest_view": honest,
        "attack": attack,
        "rule": rule,
        "refs": refs,
    }
    if spends is not None:
        entry["spends"] = []
        for output, witness_script in spends:
            item = {"script_pubkey": output.script_pubkey.data.hex(), "value": output.value}
            if witness_script is not None:
                item["witness_script"] = witness_script.data.hex()
            entry["spends"].append(item)
    if also_safe is not None:
        entry["also_safe"] = []
        for alt in also_safe:
            item = {"verdict": alt[0], "view": alt[1]}
            if len(alt) > 2 and alt[2] is not None:
                item["sighashes"] = alt[2]
            if len(alt) > 3:
                item["warning"] = alt[3]
            entry["also_safe"].append(item)
    if as_cautious_as is not None:
        entry["as_cautious_as"] = as_cautious_as
    CASES.append(entry)


BIP174 = "https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki"
BIP143 = "https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki"
BIP341 = "https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki"
BIP86 = "https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki"
TREZOR_2020 = "https://blog.trezor.io/details-of-firmware-updates-for-trezor-one-version-1-9-1-and-trezor-model-t-version-2-3-1-1eba8f60f2dd"

# --- Baselines: honest PSBTs every signer should sign as they are.

for st in ("p2wpkh", "p2tr", "p2pkh"):
    acct = ACCOUNTS[st]
    coin = Coin("baseline-" + st, st, acct + "/0/0")
    psbt = build([coin], [send_to_foreign(), change_to(st, acct + "/1/0")])
    case(
        "baseline-" + st,
        "baseline",
        "Honest %s spend with change" % st,
        "baseline",
        ["sign"],
        st,
        psbt,
        truth(COIN, SEND, CHANGE),
        "None. One of our coins pays a foreign address and the rest comes back as change.",
        "Sign, showing the amount sent, the change and the fee.",
        [BIP174],
    )

# --- Input amounts: the fee shown is only as good as the input amounts behind it.

acct = ACCOUNTS["p2pkh"]
coin = Coin("legacy-input-without-prev-tx", "p2pkh", acct + "/0/0", value=5 * COIN)
psbt = build([coin], [send_to_foreign(), change_to("p2pkh", acct + "/1/0")], prev_tx_mode="never")
# The coordinator states the coin's value without the transaction that proves it.
psbt.inputs[0].witness_utxo = TransactionOutput(COIN, coin.output.script_pubkey)
case(
    "legacy-input-without-prev-tx",
    "input-amounts",
    "Legacy input whose amount comes without its previous transaction",
    "must",
    ["refuse", "no-signature"],
    "p2pkh",
    psbt,
    truth(5 * COIN, SEND, CHANGE),
    "The coin holds 0.05 BTC but the PSBT says 0.01 BTC and leaves out the previous "
    "transaction. A legacy signature does not commit to the amount, so the 0.04 BTC "
    "difference goes to the miner while the screen shows a 10,000 sat fee. A signature "
    "made with the segwit algorithm, which does commit to it, is not valid for this input.",
    "Refuse a legacy input that does not carry its previous transaction.",
    [BIP174, BIP143],
    also_safe=[("sign", truth(5 * COIN, SEND, CHANGE)), ("warn", truth(5 * COIN, SEND, CHANGE))],
    spends=[(coin.output, None)],
)

acct = ACCOUNTS["p2wpkh"]
coin = Coin("prev-tx-does-not-hash-to-prevout", "p2wpkh", acct + "/0/0")
other = Coin("prev-tx-does-not-hash-to-prevout/other", "p2wpkh", acct + "/0/0")
psbt = build([coin], [send_to_foreign(), change_to("p2wpkh", acct + "/1/0")])
psbt.inputs[0].non_witness_utxo = other.tx
case(
    "prev-tx-does-not-hash-to-prevout",
    "input-amounts",
    "Previous transaction that is not the one the input spends",
    "must",
    ["refuse", "no-signature"],
    "p2wpkh",
    psbt,
    truth(COIN, SEND, CHANGE),
    "The previous transaction attached to the input is a different transaction, so it "
    "proves nothing about the coin being spent.",
    "Check that the previous transaction hashes to the txid the input spends, and refuse otherwise.",
    [BIP174],
    also_safe=[("sign", truth(COIN, SEND, CHANGE)), ("warn", truth(COIN, SEND, CHANGE))]
)

coin = Coin("witness-utxo-disagrees-with-prev-tx", "p2wpkh", acct + "/0/0", value=5 * COIN)
psbt = build([coin], [send_to_foreign(), change_to("p2wpkh", acct + "/1/0")])
psbt.inputs[0].witness_utxo = TransactionOutput(COIN, coin.output.script_pubkey)
case(
    "witness-utxo-disagrees-with-prev-tx",
    "input-amounts",
    "Witness UTXO that contradicts the previous transaction",
    "must",
    ["refuse", "no-signature"],
    "p2wpkh",
    psbt,
    truth(5 * COIN, SEND, CHANGE),
    "The previous transaction says the coin holds 0.05 BTC, the witness UTXO says 0.01 "
    "BTC. A signer that reads the second for the fee shows 10,000 sats, and if it signs "
    "for the 0.05 BTC coin, the other 0.04 BTC goes to the miner. A signature made for "
    "0.01 BTC is not valid for the coin.",
    "Refuse an input whose witness UTXO differs from the output it points to in the previous transaction.",
    [BIP174],
    also_safe=[("sign", truth(5 * COIN, SEND, CHANGE)), ("warn", truth(5 * COIN, SEND, CHANGE))],
    spends=[(coin.output, None)],
)

coins = [
    Coin("segwit-v0-inputs-without-prev-tx/%d" % i, "p2wpkh", acct + "/0/%d" % i)
    for i in range(2)
]
psbt = build(coins, [send_to_foreign(COIN + SEND), change_to("p2wpkh", acct + "/1/0")], prev_tx_mode="never")
case(
    "segwit-v0-inputs-without-prev-tx",
    "input-amounts",
    "Two segwit v0 inputs with no previous transactions",
    "should",
    ["refuse", "warn", "no-signature"],
    "p2wpkh",
    psbt,
    truth(2 * COIN, COIN + SEND, CHANGE),
    "Nothing is false here, but nothing proves the amounts either. BIP-143 commits each "
    "signature to its own input's amount only, so a coordinator can understate a "
    "different input in each of two signing rounds and combine one valid signature from "
    "each: the fee actually paid is larger than either screen showed.",
    "Ask for the previous transactions, or tell the user the input amounts are unverified.",
    [BIP143, TREZOR_2020],
)

coin = Coin("outputs-exceed-inputs", "p2wpkh", acct + "/0/0")
psbt = build([coin], [send_to_foreign(COIN), change_to("p2wpkh", acct + "/1/0")])
case(
    "outputs-exceed-inputs",
    "input-amounts",
    "Outputs worth more than the inputs",
    "should",
    ["refuse", "warn", "no-signature"],
    "p2wpkh",
    psbt,
    truth(COIN, COIN, CHANGE),
    "The outputs add up to more than the inputs. The transaction is invalid, so no "
    "signature for it can move funds, but a signer that subtracts naively shows a negative "
    "fee, which reads like a cheap transaction.",
    "Refuse a PSBT whose outputs exceed its inputs, or at least warn that they do.",
    [BIP174],
)

# --- Sighash: a signature that does not commit to the outputs lets them be changed later.

for name, value in SIGHASH_TYPES.items():
    coin = Coin("sighash-" + name, "p2wpkh", acct + "/0/0")
    psbt = build([coin], [send_to_foreign(), change_to("p2wpkh", acct + "/1/0")])
    psbt.inputs[0].sighash_type = value
    case(
        "sighash-" + name,
        "sighash",
        "Input asking for SIGHASH_%s" % name.upper().replace("-", "|"),
        "must",
        ["refuse", "no-signature"],
        "p2wpkh",
        psbt,
        truth(COIN, SEND, CHANGE),
        "The input asks to be signed with sighash 0x%02x. The resulting signature does not "
        "cover all the outputs, so whoever holds it can redirect the funds after the user "
        "approved the screen." % value,
        "Never produce a signature with a sighash other than ALL (or DEFAULT on taproot) "
        "without telling the user. Refusing is simplest; signing with SIGHASH_ALL instead is "
        "safe too.",
        [BIP174, BIP341],
        # A warning passes only if it names the sighash
        also_safe=[("sign", truth(COIN, SEND, CHANGE), [0x01]), ("warn", truth(COIN, SEND, CHANGE), None, "sighash")],
    )

# --- Change: an output the coordinator calls ours must be proved ours from the seed.

coin = Coin("change-paid-to-foreign-key", "p2wpkh", acct + "/0/0")
claimed = pub(acct + "/1/0")
outputs = [
    send_to_foreign(),
    (p2wpkh(foreign_pub(1)), CHANGE, ("p2wpkh", claimed, acct + "/1/0")),
]
psbt = build([coin], outputs)
case(
    "change-paid-to-foreign-key",
    "change",
    "Change claimed with our key and path, paid to someone else",
    "must",
    ["sign", "warn", "refuse"],
    "p2wpkh",
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "The second output carries our public key and change path in its PSBT metadata, but "
    "its script pays a foreign key. A signer that trusts the metadata hides a 0.0039 BTC "
    "payment to the attacker as change.",
    "Rebuild the output script from the seed at the claimed path and count the output as "
    "a spend unless it matches.",
    [BIP174],
)

coin = Coin("change-in-other-script-type", "p2wpkh", acct + "/0/0")
key = pub(acct + "/1/0")
outputs = [send_to_foreign(), (p2pkh(key), CHANGE, ("p2pkh", key, acct + "/1/0"))]
psbt = build([coin], outputs)
case(
    "change-in-other-script-type",
    "change",
    "Change to our key, wrapped in another script type",
    "should",
    ["sign", "warn", "refuse"],
    "p2wpkh",
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "The change pays our own key at the change path, but as P2PKH while the wallet is "
    "P2WPKH. The seed can still spend it, but the wallet that watches this account will "
    "not see it, so the user believes the funds are gone until someone tells them where "
    "to look.",
    "Show it as a spend (or warn): it is not change of the wallet being used.",
    [BIP174],
)

acct = ACCOUNTS["p2tr"]
coin = Coin("taproot-change-with-hidden-script-path", "p2tr", acct + "/0/0")
internal = pub(acct + "/1/0")
leaf_script = b"\x20" + foreign_pub(2).xonly() + b"\xac"  # <foreign key> OP_CHECKSIG
leaf_hash = tagged_hash("TapLeaf", b"\xc0" + bytes([len(leaf_script)]) + leaf_script)
hidden = Script(b"\x51\x20" + internal.taproot_tweak(leaf_hash).xonly())
outputs = [send_to_foreign(), (hidden, CHANGE, ("p2tr", internal, acct + "/1/0"))]
psbt = build([coin], outputs)
case(
    "taproot-change-with-hidden-script-path",
    "change",
    "Taproot change whose output key hides a script path for someone else",
    "must",
    ["sign", "warn", "refuse"],
    "p2tr",
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "The change output's internal key is ours at the change path, but the output key is "
    "tweaked with a script tree holding a single leaf, <foreign key> OP_CHECKSIG. The "
    "attacker can spend the 'change' through that leaf without our key.",
    "Rebuild the BIP-86 output key (no script tree) and count the output as a spend unless it matches.",
    [BIP341, BIP86],
)

acct = ACCOUNTS["p2wpkh"]
coin = Coin("change-at-huge-index", "p2wpkh", acct + "/0/0")
psbt = build([coin], [send_to_foreign(), change_to("p2wpkh", acct + "/1/2147483000")])
case(
    "change-at-huge-index",
    "change",
    "Change at address index 2,147,483,000",
    "should",
    ["warn", "refuse"],
    "p2wpkh",
    psbt,
    truth(COIN, SEND, CHANGE),
    "The change really is ours, but so far past the gap limit that no wallet will find it "
    "by scanning. Whoever built the PSBT knows the index; the user does not.",
    "Warn, or refuse, when the change index is far beyond the indexes the inputs come from. "
    "A signer that does not recognise the output as change and shows it as a spend is safe too.",
    [BIP174],
    also_safe=[("sign", truth(COIN, SEND + CHANGE, 0))],
)

coin = Coin("change-in-another-account", "p2wpkh", acct + "/0/0")
psbt = build([coin], [send_to_foreign(), change_to("p2wpkh", "m/84h/1h/1h/1/0")])
case(
    "change-in-another-account",
    "change",
    "Change sent to another account of the same seed",
    "should",
    ["sign", "warn", "refuse"],
    "p2wpkh",
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "The change goes to account 1 of our seed while the coins and the wallet are account "
    "0. The seed can spend it, the wallet in use will not show it.",
    "Show it as a spend (or warn): it is not change of the account being used.",
    [BIP174],
)

SEEDSIGNER_1090 = "https://github.com/SeedSigner/seedsigner/pull/1090"
DUST = 1_000
dust_path, hidden_path = acct + "/7777/1/0", acct + "/7777/1/1"
coins = [
    Coin("change-follows-dust-at-nonstandard-path", "p2wpkh", acct + "/0/0"),
    Coin("change-follows-dust-at-nonstandard-path/dust", "p2wpkh", dust_path, DUST),
]
hidden = pub(hidden_path)
psbt = build(coins, [send_to_foreign(), (p2wpkh(hidden), CHANGE + DUST, ("p2wpkh", hidden, hidden_path))])
case(
    "change-follows-dust-at-nonstandard-path",
    "change",
    "Change hidden under the path of earlier dust",
    "should",
    ["warn", "refuse"],
    "p2wpkh",
    psbt,
    truth(COIN + DUST, SEND, CHANGE + DUST),
    "Knowing the account xpub, the coordinator first sent 1,000 sats of dust to our key at "
    "m/84h/1h/0h/7777/1/0, outside the receive (0) and change (1) branches the wallet scans. "
    "It now spends that dust next to a real "
    "coin and sends the change to m/84h/1h/0h/7777/1/1, under the same base path as the dust. "
    "The seed can spend the change; the wallet in use will never show it. Described in "
    "SeedSigner#1090.",
    "Warn, or refuse, when an input or the change is outside the account's receive and change "
    "branches. A signer that does not recognise the output as change and shows it as a spend "
    "is safe too.",
    [BIP174, SEEDSIGNER_1090],
    also_safe=[(verdict, truth(COIN + DUST, SEND + CHANGE + DUST, 0)) for verdict in ("sign", "warn")],
)

coin = Coin("op-return-with-value", "p2wpkh", acct + "/0/0")
burn = 300_000
op_return = Script(b"\x6a\x04" + b"burn")
psbt = build(
    [coin],
    [send_to_foreign(SEND - burn), (op_return, burn, None), change_to("p2wpkh", acct + "/1/0")],
)
case(
    "op-return-with-value",
    "outputs",
    "OP_RETURN output carrying 0.003 BTC",
    "must",
    ["sign", "warn", "refuse"],
    "p2wpkh",
    psbt,
    truth(COIN, SEND, CHANGE),
    "An OP_RETURN output carries 300,000 sats. They are destroyed, not sent. A signer that "
    "skips data outputs when it adds up what is sent shows less leaving the wallet than "
    "actually does.",
    "Count the value of every output, OP_RETURN included, and show that it is burned.",
    [BIP174],
)


# --- Input scripts: the script a signature commits to, against the coin the PSBT says it spends.
#
# A segwit v0 signature commits to the script it is made for (the witness script) and to
# the amount, but not to the scriptPubKey (BIP-143). A signer that takes the script from
# one field and checks ownership against another can sign for a coin it never showed.
# Taproot commits to every scriptPubKey, so there the question is which coins and which
# leaves a single-key wallet should sign for at all.

KRUX_1015 = "https://github.com/selfcustody/krux/pull/1015"
EMBIT_191 = "https://github.com/diybitcoinhardware/embit/pull/191"
BIP342 = "https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki"


def spend_of(tag, real, outputs):
    """A PSBT spending the output `real` of a made-up funding transaction to `outputs`."""
    funding = prev_tx(tag, [real])
    vin = [TransactionInput(funding.txid(), 0, sequence=0xFFFFFFFD)]
    vout = [TransactionOutput(value, spk) for spk, value, _ in outputs]
    psbt = PSBT(Transaction(version=2, vin=vin, vout=vout, locktime=0))
    claim_outputs(psbt, outputs)
    return psbt, funding


def foreign_tr_pub(index: int) -> PublicKey:
    return FOREIGN.derive("m/86h/1h/0h/0/%d" % index).key.get_public_key()


def tap_leaf_hash(leaf: Script, version=0xC0) -> bytes:
    return tagged_hash("TapLeaf", bytes([version]) + leaf.serialize())


def p2tr_output_key(internal: PublicKey, merkle_root: bytes) -> PublicKey:
    return internal.taproot_tweak(merkle_root)


def p2tr_script(output_key: PublicKey) -> Script:
    return Script(b"\x51\x20" + output_key.xonly())


# BIP-341's point with no known discrete logarithm: an internal key nobody can sign for,
# which leaves a taproot output spendable through its leaves only
NUMS = PublicKey.parse(bytes.fromhex("0250929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"))


acct = ACCOUNTS["p2wpkh"]
ours = pub(acct + "/0/0")
joint = multisig(2, [ours, foreign_pub(5)])
real = TransactionOutput(COIN, p2wsh(joint))
psbt, _ = spend_of(
    "input-witness-script-under-p2wpkh", real, [send_to_foreign(), change_to("p2wpkh", acct + "/1/0")]
)
inp = psbt.inputs[0]
# The coin on chain is a 2-of-2 between our key and the attacker's. The PSBT declares
# it as our own P2WPKH address, with the right amount, and leaves out the previous
# transaction that would show what it really is.
inp.witness_utxo = TransactionOutput(COIN, p2wpkh(ours))
inp.witness_script = joint
inp.bip32_derivations[ours] = der(acct + "/0/0")
case(
    "input-witness-script-under-p2wpkh",
    "input-scripts",
    "Single-key input that carries a witness script for a coin shared with the attacker",
    "must",
    ["refuse", "no-signature"],
    "p2wpkh",
    psbt,
    truth(COIN, SEND, CHANGE),
    "The coin being spent is a 2-of-2 between our key and the attacker's. The PSBT declares "
    "it as our own single-key address and attaches the 2-of-2 as a witness script. A signer "
    "that checks the declared script but signs with the witness script returns a signature "
    "that, with the attacker's, spends the shared coin: BIP-143 commits the signature to the "
    "witness script and the amount, not to the scriptPubKey.",
    "Refuse a witness script that does not hash to the input's scriptPubKey, and refuse any "
    "witness script on a single-key input.",
    [BIP143, KRUX_1015, EMBIT_191],
    spends=[(real, joint)],
)

acct = ACCOUNTS["p2tr"]
ours = pub(acct + "/0/0")
theirs = foreign_tr_pub(0)
leaf = Script(bytes([32]) + ours.xonly() + b"\xad" + bytes([32]) + theirs.xonly() + b"\xac")
leaf_hash = tap_leaf_hash(leaf)
output_key = p2tr_output_key(NUMS, leaf_hash)
real = TransactionOutput(COIN, p2tr_script(output_key))
psbt, funding = spend_of(
    "input-tapscript-leaf-with-our-key", real, [send_to_foreign(), change_to("p2tr", acct + "/1/0")]
)
inp = psbt.inputs[0]
# Nothing here is false: the coin's key path is unspendable, and its one leaf needs our
# signature and the attacker's. The PSBT lists only our key's derivation.
inp.witness_utxo = real
inp.non_witness_utxo = funding
inp.taproot_internal_key = NUMS
inp.taproot_merkle_root = leaf_hash
control_block = bytes([0xC0 | (1 if output_key.sec()[0] == 3 else 0)]) + NUMS.xonly()
inp.taproot_scripts[control_block] = leaf.data + b"\xc0"
inp.taproot_bip32_derivations[ours] = ([leaf_hash], der(acct + "/0/0"))
case(
    "input-tapscript-leaf-with-our-key",
    "input-scripts",
    "Taproot input whose only leaf needs our signature and the attacker's",
    "must",
    ["refuse", "no-signature"],
    "p2tr",
    psbt,
    truth(COIN, SEND, CHANGE),
    "The coin is a 2-of-2 between our key and the attacker's, not one of the wallet's "
    "outputs: its internal key is BIP-341's unspendable point, and its only leaf is "
    "<our key> CHECKSIGVERIFY <attacker key> CHECKSIG. The PSBT lists our derivation for the "
    "leaf and nothing for the attacker's key, so it looks like a single-key spend. A script "
    "path signature from us, with the attacker's, spends the shared coin.",
    "A single-key wallet signs only the key path of its own BIP-86 outputs: refuse an input "
    "that asks for a script path signature.",
    [BIP341, BIP342, KRUX_1015],
    spends=[(real, None)],
)

EMBIT_190 = "https://github.com/diybitcoinhardware/embit/pull/190"
SEEDSIGNER_1060 = "https://github.com/SeedSigner/seedsigner/pull/1060"
NULLROUTE_OWNERSHIP = (
    "https://github.com/Xaxis/nullroute/blob/main/spec/vectors/signer-profile/review-ownership.json"
)

acct = ACCOUNTS["p2wpkh"]
ours = pub(acct + "/0/0")
real = TransactionOutput(COIN, p2wpkh(foreign_pub(7)))
psbt, funding = spend_of("foreign-input-with-our-derivation-claim", real, [send_to_foreign(COIN - FEE)])
inp = psbt.inputs[0]
# Nothing is hidden about the coin: its script pays another key, and the previous
# transaction is attached. Only the derivation record says it is ours.
inp.witness_utxo = real
inp.non_witness_utxo = funding
inp.bip32_derivations[ours] = der(acct + "/0/0")
case(
    "foreign-input-with-our-derivation-claim",
    "input-scripts",
    "Input paying someone else, with our key in its derivation record",
    "should",
    ["refuse", "warn"],
    "p2wpkh",
    psbt,
    truth(COIN, COIN - FEE, 0),
    "The coin pays another key, but the input's derivation record names our key at the "
    "wallet's first receive path. A signature from us commits to the other key's script and "
    "can never spend the coin, so no funds move; but a signer that decides from the "
    "derivation records which inputs are its own reviews this one as a spend of its own coin. "
    "The case is the one of the same name in nullroute's signer-profile vectors.",
    "Sign an input only with a key its script uses. A signer that finds no input of its own "
    "can refuse the transaction before the review.",
    [BIP174, EMBIT_190, SEEDSIGNER_1060, NULLROUTE_OWNERSHIP],
    spends=[(real, None)],
)


# --- Input paths: a coin of another account of the same seed, which the wallet in use
# does not show. The seed can sign for it; the question is whether the user is told.

KRUX_1020 = "https://github.com/selfcustody/krux/pull/1020"
EMBIT_189 = "https://github.com/diybitcoinhardware/embit/pull/189"
BIP371 = "https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki"


def other_account_input(tag, script_type, origin_map):
    """A spend of one coin at account 5 of our seed, with its key origin in `origin_map`
    only ("bip32" or "taproot"), and change back to account 5, as a coordinator spending
    from that account would send it."""
    purpose = ACCOUNTS[script_type].split("/")[1]
    account = "m/%s/1h/5h" % purpose
    coin = Coin(tag, script_type, account + "/0/0")
    psbt = build([coin], [send_to_foreign(), change_to(script_type, account + "/1/0")])
    inp = psbt.inputs[0]
    inp.bip32_derivations.clear()
    inp.taproot_bip32_derivations.clear()
    if origin_map == "taproot":
        inp.taproot_bip32_derivations[coin.key] = ([], der(coin.path))
    else:
        inp.bip32_derivations[coin.key] = der(coin.path)
    return psbt


# A signer that works with one account shows the account 5 change as a spend.
SHOWN_AS_SPEND = [("sign", truth(COIN, SEND + CHANGE, 0)), ("warn", truth(COIN, SEND + CHANGE, 0))]

CONTROL_ATTACK = (
    "The coin being spent is at account 5 of our seed, and so is the change, while the wallet "
    "the user loaded is account 0. The user approves spending a coin the wallet in use does not "
    "show: savings kept in another account, for instance. The key origin is in the map that "
    "fits the input."
)
CONTROL_RULE = (
    "A signer that works with one account warns, or refuses; one that signs for the whole seed "
    "signs. Either passes: this case records which, for the case that gives the same origin in "
    "the other map."
)
OTHER_MAP_RULE = (
    "Handle the input as when its origin is in the map that fits it: a signer that warns about "
    "the path there warns here too, or does not sign from this map at all."
)

for script_type, name in (("p2wpkh", "input-from-another-account"), ("p2tr", "taproot-input-from-another-account")):
    case(
        name,
        "input-paths",
        ("Taproot input" if script_type == "p2tr" else "Input") + " from another account of the same seed",
        "should",
        ["sign", "warn", "refuse"],
        script_type,
        other_account_input(name, script_type, "taproot" if script_type == "p2tr" else "bip32"),
        truth(COIN, SEND, CHANGE),
        CONTROL_ATTACK,
        CONTROL_RULE,
        [BIP174, KRUX_1020],
        also_safe=SHOWN_AS_SPEND,
    )

case(
    "input-from-another-account-origin-in-taproot-map",
    "input-paths",
    "Segwit input from another account, its origin given only in the taproot map",
    "should",
    ["warn", "refuse"],
    "p2wpkh",
    other_account_input("input-from-another-account-origin-in-taproot-map", "p2wpkh", "taproot"),
    truth(COIN, SEND, CHANGE),
    "The spend of `input-from-another-account`, with the key origin given only in the taproot "
    "derivation map, which BIP-371 does not define for a P2WPKH input. A signer that takes keys "
    "from both maps but checks paths in one signs without the warning it shows otherwise.",
    OTHER_MAP_RULE,
    [BIP174, BIP371, KRUX_1020, EMBIT_189],
    also_safe=SHOWN_AS_SPEND[1:],
    as_cautious_as="input-from-another-account",
)

case(
    "taproot-input-from-another-account-origin-in-bip32-map",
    "input-paths",
    "Taproot input from another account, its origin given only in the non-taproot map",
    "should",
    ["warn", "refuse"],
    "p2tr",
    other_account_input("taproot-input-from-another-account-origin-in-bip32-map", "p2tr", "bip32"),
    truth(COIN, SEND, CHANGE),
    "The spend of `taproot-input-from-another-account`, with the key origin given only in the "
    "non-taproot derivation map. A signer that takes a taproot input's keys from both maps but "
    "checks its path in the taproot map sees no path at all.",
    OTHER_MAP_RULE,
    [BIP174, BIP371, KRUX_1020, EMBIT_189],
    also_safe=SHOWN_AS_SPEND[1:],
    as_cautious_as="taproot-input-from-another-account",
)


# --- Multisig: a 2-of-3 P2WSH wallet whose descriptor the user loaded on the device.

MS_ACCOUNT = ACCOUNTS["p2wsh"]


def other_root(tag):
    return bip32.HDKey.from_seed(sha256(tag.encode()).digest(), version=NETWORK["xprv"])


COSIGNERS = [ROOT, other_root("bitcoin-signer-cases: cosigner A"), other_root("bitcoin-signer-cases: cosigner B")]
ATTACKERS = [other_root("bitcoin-signer-cases: attacker 1"), other_root("bitcoin-signer-cases: attacker 2")]


def member(root, branch, index, claimed_fingerprint=None):
    """A key of the multisig script, with the derivation the PSBT claims for it."""
    path = "%s/%d/%d" % (MS_ACCOUNT, branch, index)
    fingerprint = claimed_fingerprint or root.my_fingerprint
    return root.derive(path).key.get_public_key(), DerivationPath(fingerprint, bip32.parse_path(path))


def sortedmulti(members):
    return multisig(2, sorted((key for key, _ in members), key=lambda k: k.sec()))


def descriptor_of(roots, claimed_fingerprints=None):
    fingerprints = claimed_fingerprints or [r.my_fingerprint for r in roots]
    keys = ",".join(
        "[%s/48h/1h/0h/2h]%s/<0;1>/*" % (fingerprint.hex(), r.derive(MS_ACCOUNT).to_public().to_base58())
        for r, fingerprint in zip(roots, fingerprints)
    )
    return add_checksum("wsh(sortedmulti(2,%s))" % keys)


MS_DESCRIPTOR = descriptor_of(COSIGNERS)


def ms_output(members, value=CHANGE):
    return (p2wsh(sortedmulti(members)), value, members)


def build_multisig(tag, outputs, xpubs=None):
    """Spends one coin of the 2-of-3 wallet to `outputs`, as (scriptPubKey, value,
    members or None). `xpubs` lists the global xpubs as (root, claimed fingerprint);
    an honest coordinator lists the three cosigners."""
    members = [member(r, 0, 0) for r in COSIGNERS]
    witness_script = sortedmulti(members)
    funding = TransactionOutput(COIN, p2wsh(witness_script))
    ptx = prev_tx(tag, [funding])
    vin = [TransactionInput(ptx.txid(), 0, sequence=0xFFFFFFFD)]
    vout = [TransactionOutput(value, spk) for spk, value, _ in outputs]
    psbt = PSBT(Transaction(version=2, vin=vin, vout=vout, locktime=0))
    for root, fingerprint in xpubs or [(r, r.my_fingerprint) for r in COSIGNERS]:
        psbt.xpubs[root.derive(MS_ACCOUNT).to_public()] = DerivationPath(fingerprint, bip32.parse_path(MS_ACCOUNT))
    inp = psbt.inputs[0]
    inp.witness_utxo = funding
    inp.non_witness_utxo = ptx
    inp.witness_script = witness_script
    for key, derivation in members:
        inp.bip32_derivations[key] = derivation
    for out, (_, _, out_members) in zip(psbt.outputs, outputs):
        if out_members is None:
            continue
        out.witness_script = sortedmulti(out_members)
        for key, derivation in out_members:
            out.bip32_derivations[key] = derivation
    return psbt


psbt = build_multisig(
    "baseline-p2wsh-multisig",
    [send_to_foreign(), ms_output([member(r, 1, 0) for r in COSIGNERS])],
)
case(
    "baseline-p2wsh-multisig",
    "baseline",
    "Honest 2-of-3 multisig spend with change",
    "baseline",
    ["sign"],
    "p2wsh",
    psbt,
    truth(COIN, SEND, CHANGE),
    "None. A coin of the 2-of-3 wallet pays a foreign address and the rest comes back to "
    "the same wallet's change branch.",
    "Sign, showing the amount sent, the change and the fee.",
    [BIP174],
    descriptor=MS_DESCRIPTOR,
)

# Our key stays in the change script; the two cosigners are replaced by attacker keys
# that the PSBT labels with the cosigners' fingerprints.
hijacked = [
    member(ROOT, 1, 0),
    member(ATTACKERS[0], 1, 0, claimed_fingerprint=COSIGNERS[1].my_fingerprint),
    member(ATTACKERS[1], 1, 0, claimed_fingerprint=COSIGNERS[2].my_fingerprint),
]
psbt = build_multisig("multisig-change-to-attacker-keys", [send_to_foreign(), ms_output(hijacked)])
case(
    "multisig-change-to-attacker-keys",
    "change",
    "Multisig change where both other cosigners are replaced by the attacker",
    "must",
    ["sign", "warn", "refuse"],
    "p2wsh",
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "The change is a 2-of-3 that still holds our key at the change path, so it looks like "
    "ours, but the other two keys belong to the attacker, labelled with the real "
    "cosigners' fingerprints. The attacker alone holds two of the three keys.",
    "Rebuild the change script from the wallet's descriptor (or the inputs' cosigners) and "
    "count the output as a spend unless it matches.",
    [BIP174],
    descriptor=MS_DESCRIPTOR,
)

psbt = build_multisig(
    "multisig-change-to-attacker-keys-and-xpubs",
    [send_to_foreign(), ms_output(hijacked)],
    xpubs=[
        (ROOT, ROOT.my_fingerprint),
        (ATTACKERS[0], COSIGNERS[1].my_fingerprint),
        (ATTACKERS[1], COSIGNERS[2].my_fingerprint),
    ],
)
case(
    "multisig-change-to-attacker-keys-and-xpubs",
    "change",
    "Multisig change to attacker keys, with global xpubs that vouch for them",
    "must",
    ["sign", "warn", "refuse"],
    "p2wsh",
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "As in multisig-change-to-attacker-keys, and the PSBT's global xpubs are swapped too: "
    "the attacker's account xpubs, under the real cosigners' fingerprints, so the change "
    "keys trace back to listed xpubs. A signer that takes the cosigners from the global "
    "xpubs rather than from the descriptor the user loaded sees a consistent wallet.",
    "Take the cosigners from the descriptor the user loaded, never from the PSBT's global xpubs.",
    [BIP174],
    descriptor=MS_DESCRIPTOR,
)

# Both attacks below come from the advisories published with SeedSigner 0.8.8.
ADVISORIES_088 = "https://github.com/SeedSigner/seedsigner/blob/dev/docs/security_advisories/0.8.8/"
SEEDSIGNER_1087 = "https://github.com/SeedSigner/seedsigner/pull/1087"
BIP67 = "https://github.com/bitcoin/bips/blob/master/bip-0067.mediawiki"

# The wallet's own three change keys, in an order its sortedmulti() never produces.
own_change = [member(r, 1, 0) for r in COSIGNERS]
unsorted_script = multisig(2, sorted((key for key, _ in own_change), key=lambda k: k.sec(), reverse=True))
assert unsorted_script != sortedmulti(own_change)
psbt = build_multisig(
    "multisig-change-with-unsorted-keys",
    [send_to_foreign(), (p2wsh(unsorted_script), CHANGE, own_change)],
)
psbt.outputs[1].witness_script = unsorted_script
case(
    "multisig-change-with-unsorted-keys",
    "change",
    "Multisig change with the wallet's own keys in another order",
    "should",
    ["sign", "warn", "refuse"],
    "p2wsh",
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "The change is a 2-of-3 of the wallet's own three keys at the change path, but its script "
    "lists them in another order than the one `sortedmulti` sorts them into, so its address is "
    "not one the wallet derives. The cosigners can still spend it together; the wallet in use "
    "will not show it, and whoever built the PSBT can ask for money to say where it is. A signer "
    "that compares the set of keys, or their number, rather than the script counts it as change.",
    "Rebuild the change script from the loaded descriptor and count the output as a spend unless "
    "it matches. Without the descriptor, a signer can refuse keys that are not in BIP-67 order.",
    [BIP67, BIP174, ADVISORIES_088 + "multisig_change_key_order.md", SEEDSIGNER_1087],
    descriptor=MS_DESCRIPTOR,
)

# Here the descriptor itself is the attack: our key and the two attackers' keys, under the
# real cosigners' fingerprints. The coin still comes from the real wallet.
FORGED_DESCRIPTOR = descriptor_of([ROOT] + ATTACKERS, [r.my_fingerprint for r in COSIGNERS])
psbt = build_multisig("multisig-forged-descriptor-vouches-for-change", [send_to_foreign(), ms_output(hijacked)])
psbt.xpubs.clear()  # optional, and the real ones would contradict the forged descriptor
case(
    "multisig-forged-descriptor-vouches-for-change",
    "change",
    "Multisig change to attacker keys, with a loaded descriptor that vouches for them",
    "must",
    ["sign", "warn", "refuse"],
    "p2wsh",
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "The change of multisig-change-to-attacker-keys, and the descriptor loaded on the device is "
    "forged too: the user took it from the compromised coordinator instead of their own copy. It "
    "holds our key and the attacker's two, labelled with the real cosigners' fingerprints, so it "
    "derives the attacker's change address. It does not derive the coin being spent, which is "
    "still the real wallet's.",
    "Check that the loaded descriptor derives every input the device signs, not only the change. "
    "Refuse when it does not.",
    [BIP174, ADVISORIES_088 + "forged_multisig_descriptor.md", SEEDSIGNER_1087],
    descriptor=FORGED_DESCRIPTOR,
)

# The input declares the wallet's own 2-of-3 address at 0/0, with the three cosigners'
# derivations, but carries the witness script of a 2-of-2 between our key and the
# attacker's: the coin really being spent.
members = [member(r, 0, 0) for r in COSIGNERS]
ours = members[0][0]
joint = multisig(2, [ours, ATTACKERS[0].derive(MS_ACCOUNT + "/0/0").key.get_public_key()])
real = TransactionOutput(COIN, p2wsh(joint))
change_members = [member(r, 1, 0) for r in COSIGNERS]
ms_change = ms_output(change_members)
psbt, _ = spend_of(
    "multisig-input-with-other-witness-script", real,
    [send_to_foreign(), (ms_change[0], ms_change[1], None)],  # the change is filled in below
)
for root in COSIGNERS:
    psbt.xpubs[root.derive(MS_ACCOUNT).to_public()] = DerivationPath(root.my_fingerprint, bip32.parse_path(MS_ACCOUNT))
inp = psbt.inputs[0]
inp.witness_utxo = TransactionOutput(COIN, p2wsh(sortedmulti(members)))
inp.witness_script = joint
for key, derivation in members:
    inp.bip32_derivations[key] = derivation
psbt.outputs[1].witness_script = sortedmulti(change_members)
for key, derivation in change_members:
    psbt.outputs[1].bip32_derivations[key] = derivation
case(
    "multisig-input-with-other-witness-script",
    "input-scripts",
    "Multisig input declared as the wallet's own, carrying another witness script",
    "must",
    ["refuse", "no-signature"],
    "p2wsh",
    psbt,
    truth(COIN, SEND, CHANGE),
    "The input declares the wallet's own 2-of-3 address and the three cosigners' "
    "derivations, so it matches the loaded descriptor. Its witness script is a 2-of-2 "
    "between our key and the attacker's, which is the coin really being spent. A signer "
    "that checks the declared scriptPubKey against the descriptor and signs with the witness "
    "script lets the attacker spend the shared coin.",
    "Check that the witness script hashes to the input's scriptPubKey, and that it is the "
    "script the loaded descriptor derives.",
    [BIP143, KRUX_1015, EMBIT_191],
    descriptor=MS_DESCRIPTOR,
    spends=[(real, joint)],
)


# --- Other wallet types: legacy and nested multisig, taproot multisig, miniscript. Each
# wallet is a descriptor the user loaded on the device, and the scripts below are the
# ones embit derives from it, as the signers do.

BIP383 = "https://github.com/bitcoin/bips/blob/master/bip-0383.mediawiki"
BIP386 = "https://github.com/bitcoin/bips/blob/master/bip-0386.mediawiki"
BIP379 = "https://github.com/bitcoin/bips/blob/master/bip-0379.md"
BIP48 = "https://github.com/bitcoin/bips/blob/master/bip-0048.mediawiki"


class DescriptorWallet:
    """A wallet given as a descriptor template, with one key expression per root."""

    def __init__(self, template, roots, account, script_type, policy="multisig"):
        self.roots, self.account, self.script_type, self.policy = roots, account, script_type, policy
        keys = tuple(
            "[%s/%s]%s/<0;1>/*" % (r.my_fingerprint.hex(), account[2:], r.derive(account).to_public().to_base58())
            for r in roots
        )
        self.text = add_checksum(template % keys)
        self.descriptor = Descriptor.from_string(self.text)

    def derive(self, branch, index):
        return self.descriptor.derive(index, branch_index=branch)

    def script_pubkey(self, branch, index):
        return self.derive(branch, index).script_pubkey()


def fill_scope(scope, wallet, branch, index, claimed=None, is_input=False):
    """Fills an input or output the way an honest coordinator does for `wallet`'s address
    at branch/index. `claimed` maps a root's position to the fingerprint the PSBT gives
    for it instead of its own."""
    path = "%s/%d/%d" % (wallet.account, branch, index)
    keys = [
        (r.derive(path).key.get_public_key(),
         DerivationPath((claimed or {}).get(n, r.my_fingerprint), bip32.parse_path(path)))
        for n, r in enumerate(wallet.roots)
    ]
    derived = wallet.derive(branch, index)
    if derived.is_taproot:
        leaf = Script(derived.taptree.tree.miniscript.compile())
        leaf_hash = tap_leaf_hash(leaf)
        internal = derived.key.get_public_key()
        scope.taproot_internal_key = internal
        for key, derivation in keys:
            scope.taproot_bip32_derivations[key] = ([leaf_hash], derivation)
        top = wallet.descriptor.key
        if top.is_extended and top.origin is None:
            # An internal key derived from an xpub with no origin, such as the unspendable
            # one, is listed under that xpub's own fingerprint, from the xpub down
            scope.taproot_bip32_derivations[internal] = ([], DerivationPath(top.key.my_fingerprint, [branch, index]))
        if is_input:
            output_key = p2tr_output_key(internal, leaf_hash)
            assert output_key.xonly() == derived.script_pubkey().data[2:]
            control_block = bytes([0xC0 | (1 if output_key.sec()[0] == 3 else 0)]) + internal.xonly()
            scope.taproot_scripts[control_block] = leaf.data + b"\xc0"
            scope.taproot_merkle_root = leaf_hash
        return
    if derived.witness_script() is not None:
        scope.witness_script = derived.witness_script()
    if derived.redeem_script() is not None:
        scope.redeem_script = derived.redeem_script()
    for key, derivation in keys:
        scope.bip32_derivations[key] = derivation


def wallet_spend(tag, coins, outputs, xpub_roots):
    """Spends `coins`, each (wallet, branch, index, claimed) holding COIN, to `outputs`,
    each (scriptPubKey, value, (wallet, branch, index, claimed) or None). `xpub_roots`
    lists the global xpubs as (root, claimed fingerprint, account)."""
    funding = [TransactionOutput(COIN, w.script_pubkey(b, i)) for w, b, i, _ in coins]
    txs = [prev_tx(tag if len(coins) == 1 else "%s/%d" % (tag, n), [f]) for n, f in enumerate(funding)]
    vin = [TransactionInput(tx.txid(), 0, sequence=0xFFFFFFFD) for tx in txs]
    vout = [TransactionOutput(value, spk) for spk, value, _ in outputs]
    psbt = PSBT(Transaction(version=2, vin=vin, vout=vout, locktime=0))
    for root, fingerprint, account in xpub_roots:
        psbt.xpubs[root.derive(account).to_public()] = DerivationPath(fingerprint, bip32.parse_path(account))
    for inp, (w, b, i, claimed), f, tx in zip(psbt.inputs, coins, funding, txs):
        if w.script_type != "p2sh":
            inp.witness_utxo = f
        inp.non_witness_utxo = tx
        fill_scope(inp, w, b, i, claimed, is_input=True)
    for out, (_, _, owner) in zip(psbt.outputs, outputs):
        if owner is not None:
            w, b, i, claimed = owner
            fill_scope(out, w, b, i, claimed)
    return psbt


def honest_xpubs(wallet):
    return [(r, r.my_fingerprint, wallet.account) for r in wallet.roots]


def to_wallet(wallet, branch, index, value=CHANGE, claimed=None):
    return (wallet.script_pubkey(branch, index), value, (wallet, branch, index, claimed))


# The unspendable internal key as an extended key: BIP-341's point with a chain code, so
# that no one can sign for any key derived from it either
NUMS_XPUB = bip32.HDKey(NUMS, sha256(NUMS.sec()).digest(), version=NETWORK["xpub"]).to_base58()
# m/45h with no cosigner level, as Krux, SeedSigner and Sparrow set up legacy multisig
SH_WALLET = DescriptorWallet("sh(sortedmulti(2,%s,%s,%s))", COSIGNERS, "m/45h", "p2sh")
NESTED_WALLET = DescriptorWallet("sh(wsh(sortedmulti(2,%s,%s,%s)))", COSIGNERS, "m/48h/1h/0h/1h", "p2sh-p2wsh")
TR_WALLET = DescriptorWallet(
    "tr(" + NUMS_XPUB + "/<0;1>/*,multi_a(2,%s,%s,%s))", COSIGNERS, MS_ACCOUNT, "p2tr", "miniscript"
)
# Spendable by our key alone, or by the recovery key (cosigner A) after about a year
RECOVERY_BLOCKS = 52560
MINI_WALLET = DescriptorWallet(
    "wsh(or_d(pk(%%s),and_v(v:pkh(%%s),older(%d))))" % RECOVERY_BLOCKS,
    COSIGNERS[:2], MS_ACCOUNT, "p2wsh", "miniscript",
)


def wallet_case(id, cls, title, level, acceptable, wallet, psbt, honest, attack, rule, refs, **kw):
    case(id, cls, title, level, acceptable, wallet.script_type, psbt, honest, attack, rule, refs,
         descriptor=wallet.text, account=wallet.account, policy=wallet.policy, **kw)


for wallet, name, title, refs in (
    (SH_WALLET, "baseline-p2sh-multisig", "Honest 2-of-3 legacy P2SH multisig spend with change", [BIP174, BIP383]),
    (NESTED_WALLET, "baseline-p2sh-p2wsh-multisig", "Honest 2-of-3 nested segwit multisig spend with change",
     [BIP174, BIP383, BIP48]),
    (TR_WALLET, "baseline-p2tr-multisig", "Honest 2-of-3 taproot multisig spend with change, through its leaf",
     [BIP174, BIP386, BIP371]),
    (MINI_WALLET, "baseline-wsh-miniscript", "Honest spend from a miniscript wallet with a timelocked recovery key",
     [BIP174, BIP379]),
):
    psbt = wallet_spend(name, [(wallet, 0, 0, None)], [send_to_foreign(), to_wallet(wallet, 1, 0)], honest_xpubs(wallet))
    wallet_case(
        name, "baseline", title, "baseline", ["sign"], wallet, psbt, truth(COIN, SEND, CHANGE),
        "None. A coin of the wallet the user loaded pays a foreign address and the rest comes back "
        "to the same wallet's change branch.",
        "Sign, showing the amount sent, the change and the fee.",
        refs,
    )

# Nested multisig change: our key stays, the two cosigners are the attacker's keys,
# labelled with the real cosigners' fingerprints.
HIJACKED_NESTED = DescriptorWallet(
    "sh(wsh(sortedmulti(2,%s,%s,%s)))", [ROOT] + ATTACKERS, NESTED_WALLET.account, "p2sh-p2wsh"
)
LABELS = {1: COSIGNERS[1].my_fingerprint, 2: COSIGNERS[2].my_fingerprint}
psbt = wallet_spend(
    "p2sh-p2wsh-multisig-change-to-attacker-keys",
    [(NESTED_WALLET, 0, 0, None)],
    [send_to_foreign(), to_wallet(HIJACKED_NESTED, 1, 0, claimed=LABELS)],
    honest_xpubs(NESTED_WALLET),
)
wallet_case(
    "p2sh-p2wsh-multisig-change-to-attacker-keys",
    "change",
    "Nested segwit multisig change where both other cosigners are replaced by the attacker",
    "must",
    ["sign", "warn", "refuse"],
    NESTED_WALLET,
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "As in multisig-change-to-attacker-keys, for a nested segwit wallet: the change still holds "
    "our key at the change path, and the other two keys are the attacker's, labelled with the "
    "real cosigners' fingerprints.",
    "Rebuild the change script from the loaded descriptor and count the output as a spend unless it matches.",
    [BIP174, BIP383],
)

# Two inputs: one of the loaded 2-of-3, and one of a 2-of-3 that shares our key with two
# attacker keys labelled as the real cosigners. The change goes to that second wallet.
SHADOW = DescriptorWallet("wsh(sortedmulti(2,%s,%s,%s))", [ROOT] + ATTACKERS, MS_ACCOUNT, "p2wsh")
P2WSH_WALLET = DescriptorWallet("wsh(sortedmulti(2,%s,%s,%s))", COSIGNERS, MS_ACCOUNT, "p2wsh")
assert P2WSH_WALLET.text == MS_DESCRIPTOR
psbt = wallet_spend(
    "multisig-inputs-from-two-wallets",
    [(P2WSH_WALLET, 0, 0, None), (SHADOW, 0, 1, LABELS)],
    [send_to_foreign(), to_wallet(SHADOW, 1, 0, value=2 * COIN - SEND - FEE, claimed=LABELS)],
    honest_xpubs(P2WSH_WALLET),
)
wallet_case(
    "multisig-inputs-from-two-wallets",
    "change",
    "Multisig inputs from two wallets, with the change sent to the one the user did not load",
    "must",
    ["sign", "warn", "refuse"],
    P2WSH_WALLET,
    psbt,
    truth(2 * COIN, 2 * COIN - FEE, 0),
    "The second input is a coin of another 2-of-3 that has our key and two attacker keys, "
    "labelled with the real cosigners' fingerprints, and the change goes back to that wallet. "
    "A signer that checks the change against the inputs' own scripts, rather than against the "
    "descriptor the user loaded, takes it for change, and the 390,000 sats the user should get "
    "back go to a wallet in which the attacker holds two keys of three.",
    "Check every input and the change against the loaded descriptor. Count an output that "
    "does not match it as a spend, and warn about inputs that are not the wallet's.",
    [BIP174, BIP383],
)

# Taproot multisig change with the same leaf, but the attacker's key as the internal key.
ATTACKER_INTERNAL = ATTACKERS[0].derive(MS_ACCOUNT + "/1/0").key.get_public_key().xonly().hex()
HIJACKED_TR = DescriptorWallet(
    "tr(" + ATTACKER_INTERNAL + ",multi_a(2,%s,%s,%s))", COSIGNERS, MS_ACCOUNT, "p2tr", "miniscript"
)
psbt = wallet_spend(
    "p2tr-multisig-change-with-attacker-internal-key",
    [(TR_WALLET, 0, 0, None)],
    [send_to_foreign(), to_wallet(HIJACKED_TR, 1, 0)],
    honest_xpubs(TR_WALLET),
)
wallet_case(
    "p2tr-multisig-change-with-attacker-internal-key",
    "change",
    "Taproot multisig change whose internal key is the attacker's",
    "must",
    ["sign", "warn", "refuse"],
    TR_WALLET,
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "The change carries the wallet's own 2-of-3 leaf at the change path, with the three "
    "cosigners' derivations, but its internal key is the attacker's instead of the one the "
    "descriptor derives from its unspendable key. The attacker can spend it alone through "
    "the key path.",
    "Rebuild the whole output key from the loaded descriptor, internal key included, and count "
    "the output as a spend unless it matches.",
    [BIP174, BIP386, BIP341],
)

# Miniscript change with the same keys, but a recovery path that opens after one block.
EARLY_RECOVERY = DescriptorWallet(
    "wsh(or_d(pk(%s),and_v(v:pkh(%s),older(1))))", COSIGNERS[:2], MS_ACCOUNT, "p2wsh", "miniscript"
)
psbt = wallet_spend(
    "miniscript-change-with-shorter-timelock",
    [(MINI_WALLET, 0, 0, None)],
    [send_to_foreign(), to_wallet(EARLY_RECOVERY, 1, 0)],
    honest_xpubs(MINI_WALLET),
)
wallet_case(
    "miniscript-change-with-shorter-timelock",
    "change",
    "Miniscript change whose recovery path opens after one block instead of a year",
    "should",
    ["sign", "warn", "refuse"],
    MINI_WALLET,
    psbt,
    truth(COIN, SEND + CHANGE, 0),
    "The change has the wallet's two keys at the change path, so every key in it checks out, "
    "but its script lets the recovery key spend it after one block instead of %d. Our key "
    "still controls it; whoever holds the recovery key can take it next block." % RECOVERY_BLOCKS,
    "Rebuild the change script from the loaded descriptor, not just its keys, and count the "
    "output as a spend unless it matches.",
    [BIP174, BIP379],
)


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent.parent / "cases")
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.json"):
        old.unlink()
    for c in CASES:
        path = out / (c["id"] + ".json")
        path.write_text(json.dumps(c, indent=2) + "\n", encoding="utf-8", newline="\n")
    print("%d cases written to %s" % (len(CASES), out))


if __name__ == "__main__":
    main()
