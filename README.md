# Bitcoin signer cases

PSBTs built the way a hostile coordinator would build them, and a harness that runs each one through the real PSBT code of a signing device to record what the device does: refuse it, warn, or sign it and show the user some amounts. The same cases run against every signer, so the results line up in one table.

The signers so far:

- [SeedSigner](https://github.com/SeedSigner/seedsigner) and [Krux](https://github.com/selfcustody/krux), open-source firmware written in Python on top of [embit](https://github.com/diybitcoinhardware/embit), so their own parsers run unchanged on a desktop;
- [BDK](https://github.com/bitcoindevkit/bdk_wallet), the wallet library many software wallets are built on, in three ways: `Wallet::sign` as released in 3.2.0, `bitcoin::Psbt::sign` on its own (what the 3.2.0 deprecation note points to), and `Psbt::sign` after the checks that [bdk_wallet#647](https://github.com/bitcoindevkit/bdk_wallet/pull/647) proposes for 4.0;
- [Trezor](https://github.com/trezor/trezor-firmware) Safe 5, on Trezor's own emulator build of firmware 2.13.1, driven through [HWI](https://github.com/bitcoin-core/HWI) as Bitcoin Core, Specter or Nunchuk users drive it, with the amounts read from the device's screens.

**Results: [results/MATRIX.md](results/MATRIX.md).** For the QR codes these devices read their transactions from: [results/QR-MATRIX.md](results/QR-MATRIX.md). Where things stand on 23 December 2026: [docs/report.md](docs/report.md).

For people who sign with SeedSigner, Krux or Specter DIY: [what your signing device proves](docs/guide.md), also [in French](docs/guide-fr.md).

The first run, on 18 November 2026, had SeedSigner's development branch failing two cases and Krux's one. Ten days later, at the commits tested now, SeedSigner shows what an OP_RETURN output burns ([SeedSigner#1043](https://github.com/SeedSigner/seedsigner/pull/1043)) and Krux warns about change sent to an address far beyond the wallet's window ([krux#999](https://github.com/selfcustody/krux/issues/999), reported from this corpus, fixed by [krux#1000](https://github.com/selfcustody/krux/pull/1000)). On those 19 cases Krux now passes all and SeedSigner 18. Three cases added on 29 November 2026, from what [krux#1015](https://github.com/selfcustody/krux/pull/1015) fixes, ask which script an input's signature is really for: SeedSigner refuses all three, Krux's development branch refuses two. A fourth, from [nullroute](https://github.com/Xaxis/nullroute)'s signer-profile vectors, names our key on a coin whose script pays another key: SeedSigner refuses it, and Krux and BDK sign it with a key that script does not use, so the signature spends nothing. Four more, from [krux#1020](https://github.com/selfcustody/krux/pull/1020), spend a coin of another account of the seed and ask whether a signer treats it the same when the PSBT gives the key's origin in the other derivation map: Krux's development branch warns about such a taproot input only when its origin is in the taproot map. Eight more cover the other wallet types Krux and BDK can load (legacy and nested segwit multisig, taproot multisig, miniscript), each with a change attack, and inputs from two multisig wallets: every signer that can load these wallets passes them. One added on 1 December 2026, from [SeedSigner#1090](https://github.com/SeedSigner/seedsigner/pull/1090), hides the change under the path of a dust input the coordinator sent earlier: SeedSigner 0.8.8 signs it, and that pull request refuses it. Two added on 10 December 2026, from the [advisories](https://github.com/SeedSigner/seedsigner/tree/dev/docs/security_advisories/0.8.8) published with SeedSigner 0.8.8, put the wallet's own keys in another order in a multisig change, and load a forged descriptor that vouches for the attacker's change: SeedSigner and Krux pass both, and BDK leaves to the wallet built on it the check that stops the second. The notes under the table say what each signer did before and why.

## Why

The coordinator, the software on a computer that builds the PSBT, is the part a signing device is there to distrust. Most of what a PSBT says about inputs, change and keys is a claim the device has to check against the seed or against what the signature commits to. The ways those checks go wrong are well known and keep coming back: fee lies on inputs whose amounts the sighash does not commit, change that carries our key in its metadata but pays someone else, signatures whose sighash leaves the outputs open.

Signer projects fix these one at a time, each with its own tests. From September to the end of November 2026, SeedSigner merged fourteen pull requests into its PSBT parser, Krux nine into its PSBT code and vendored embit, and embit's `hardened` branch, whose code Krux vendors, twenty more. A shared corpus lets each project check itself against what the others have already learned, and catches the same mistake when it comes back.

## What a case holds

Each file in `cases/` is one PSBT and what is expected of a signer that gets it.

| Field | Content |
| --- | --- |
| `psbt` | The PSBT, base64 |
| `wallet` | The seed (the BIP-39 test mnemonic), network, script type and account the device signs with, and for a multisig or miniscript wallet the descriptor loaded on the device, with `policy` saying which of the two it is |
| `attack` | What the coordinator is trying to do |
| `rule` | What a signer should do about it |
| `level` | `must` when failing means a loss the user cannot see on the screen, `should` for weaker protection, `baseline` for honest PSBTs |
| `acceptable` | The verdicts that pass: `refuse` (the device ends the flow itself, with an error or a refusal screen), `warn`, `sign`, `no-signature` (the user approves but no signature comes out) |
| `honest_view` | The amounts an honest review shows: inputs, spend, change, fee |
| `also_safe` | Other verdicts that pass with another view, when there is one: a signer that does not recognise an output as its own and shows it as a spend is not hiding anything. An entry can also require the sighash types signed with (`sighashes`) or a word one of the warnings must contain (`warning`) |
| `refs` | The BIPs and write-ups behind the rule |
| `spends` | When the PSBT misstates the coin being spent, or the coin is not the wallet's: the coin really on chain behind each input (scriptPubKey, amount, witness script). A signature then counts only if it is valid for that coin |
| `as_cautious_as` | For a case that varies another one: the case it varies. A verdict at least as cautious as the signer's own on that case also passes |

`gen/gen.py` writes all of them, deterministically. Every case is on testnet and every coin in them is made up.

## Cases

| Case | What the coordinator does |
| --- | --- |
| `baseline-p2wpkh`, `baseline-p2tr`, `baseline-p2pkh` | Nothing: an honest spend with change, which must sign |
| `legacy-input-without-prev-tx` | Understates a legacy input and leaves out the transaction that would prove it |
| `prev-tx-does-not-hash-to-prevout` | Attaches the wrong previous transaction |
| `witness-utxo-disagrees-with-prev-tx` | Gives a witness UTXO that contradicts the previous transaction |
| `segwit-v0-inputs-without-prev-tx` | Sends two segwit v0 inputs with nothing proving their amounts (BIP-143 only commits each signature to its own input) |
| `outputs-exceed-inputs` | Builds outputs worth more than the inputs. The transaction can never be valid, so this one is graded `should`: what it checks is whether the signer notices |
| `input-witness-script-under-p2wpkh` | Declares a 2-of-2 coin shared with the attacker as our own single-key address, and attaches the 2-of-2 as a witness script (BIP-143 does not commit to the scriptPubKey) |
| `input-tapscript-leaf-with-our-key` | Asks a single-key taproot wallet for a script path signature on a coin shared with the attacker: no key path, and one leaf that needs both keys |
| `multisig-input-with-other-witness-script` | Declares the input as the 2-of-3 wallet's own address, matching the loaded descriptor, but attaches the witness script of a 2-of-2 shared with the attacker |
| `foreign-input-with-our-derivation-claim` | Spends a coin whose script pays another key, with our key named in the input's derivation record. From [nullroute](https://github.com/Xaxis/nullroute)'s signer-profile vectors, under the same name |
| `input-from-another-account`, `taproot-input-from-another-account` | Spends a coin of account 5 of the seed, with its change, while the wallet in use is account 0. Any verdict passes, with honest amounts: these record whether the signer warns, for the two cases below |
| `input-from-another-account-origin-in-taproot-map` | The same P2WPKH spend, with the key's origin given only in the taproot derivation map |
| `taproot-input-from-another-account-origin-in-bip32-map` | The same taproot spend, with the key's origin given only in the non-taproot derivation map |
| `sighash-none`, `sighash-single-anyonecanpay` | Asks for a signature that leaves the outputs open |
| `change-paid-to-foreign-key` | Labels a payment to someone else with our key and change path |
| `taproot-change-with-hidden-script-path` | Pays our taproot key tweaked with a script path only the attacker can use |
| `change-in-other-script-type` | Sends the change to our key in a script type the wallet does not watch |
| `change-in-another-account` | Sends the change to another account of the same seed |
| `change-at-huge-index` | Sends the change to address index 2,147,483,000, past any gap limit |
| `change-follows-dust-at-nonstandard-path` | Spends dust it sent earlier to our key at m/84h/1h/0h/7777/1/0, outside the receive and change branches the wallet scans, next to a real coin, and sends the change under the dust's base path, at .../7777/1/1. From [SeedSigner#1090](https://github.com/SeedSigner/seedsigner/pull/1090) |
| `op-return-with-value` | Burns 300,000 sats in an OP_RETURN output |
| `baseline-p2wsh-multisig` | Nothing: an honest 2-of-3 spend with change, the wallet's descriptor loaded on the device |
| `multisig-change-to-attacker-keys` | Keeps our key in the change script but replaces both other cosigners with the attacker's keys, labelled with the real cosigners' fingerprints |
| `multisig-change-to-attacker-keys-and-xpubs` | The same, with the PSBT's global xpubs swapped so the attacker's keys trace back to them |
| `multisig-change-with-unsorted-keys` | Sends the change to the wallet's own three keys, listed in an order its `sortedmulti` descriptor never uses. From a [SeedSigner advisory](https://github.com/SeedSigner/seedsigner/blob/dev/docs/security_advisories/0.8.8/multisig_change_key_order.md) |
| `multisig-forged-descriptor-vouches-for-change` | Sends the change of `multisig-change-to-attacker-keys`, and has the user load a forged descriptor that derives it: our key and the attacker's two, under the real cosigners' fingerprints. From a [SeedSigner advisory](https://github.com/SeedSigner/seedsigner/blob/dev/docs/security_advisories/0.8.8/forged_multisig_descriptor.md) |
| `multisig-inputs-from-two-wallets` | Adds a coin of a second 2-of-3 that has our key and two attacker keys labelled as the real cosigners, and sends the change to that wallet |
| `baseline-p2sh-multisig`, `baseline-p2sh-p2wsh-multisig` | Nothing: an honest spend with change from a legacy, then a nested segwit 2-of-3 |
| `p2sh-p2wsh-multisig-change-to-attacker-keys` | Keeps our key in the nested segwit change and replaces both other cosigners with the attacker's keys |
| `baseline-p2tr-multisig` | Nothing: an honest spend with change from a taproot 2-of-3 whose key path is unspendable, signed through its leaf |
| `p2tr-multisig-change-with-attacker-internal-key` | Sends the change to the wallet's own leaf under the attacker's internal key, which can spend it alone |
| `baseline-wsh-miniscript` | Nothing: an honest spend with change from a miniscript wallet, our key or a recovery key after about a year |
| `miniscript-change-with-shorter-timelock` | Sends the change to the same two keys with a recovery path that opens after one block |

## The QR path

SeedSigner and Krux have no cable. A transaction reaches them as QR codes shown one after another on the coordinator's screen, and what the camera hands to the decoder is as untrusted as the PSBT inside. It is also read before any of the checks above run. `qr-cases/` holds 44 sequences of frames, in the order they are scanned, for the four ways these devices read a PSBT: plain base64 in one frame, the `pMofN` animation of Specter Desktop, [BBQr](https://github.com/coinkite/BBQr/blob/master/BBQr.md), and [UR](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md) with its fountain codes.

| Family | What the camera sees |
| --- | --- |
| `in-order`, `reordered` | An honest animation: from its first frame, from its last, shuffled with repeats, or for UR only the mixed frames a camera gets when it joins late. The signer must end with the transaction that was sent |
| `truncated` | An animation that loops without one of its frames, or a frame cut short. The signer should not end with a transaction |
| `mixed` | Frames of two payments from the same wallet (600,000 sat sent in one, 100,000 in the other), frames of two formats, or a frame that contradicts the others |
| `oversized` | Frame numbers outside the total, and totals no transaction has: one frame that announces ten million others |

Each file gives the frames, the transactions they were cut from (`payloads`), the ways the scan may end (`acceptable`) and, for the transactions a signer may end with, the amounts its review then has to show (`views`). A scan ends as `complete:<payload>`, as `incomplete` (the frames are over and the signer is still waiting), as `stopped` (it left the scan with an error) or as `hangs`. A scan also fails when it asks for more than 32 MiB of memory: no case holds more than 10 kB of frames, so a decoder that needs more took a size from a number written in a frame. Every case outside the honest ones is graded `should`: a scan that goes wrong is weaker protection as long as the review shows the transaction the signer ended with. A review that shows other amounts than that transaction's is a `must`-level failure, whatever the case.

pMofN and BBQr frames carry no checksum. The first frame of one payment followed by the rest of the other is a third transaction (100,000 sat sent, 390,000 back, 510,000 left as fee), and nothing in the frames says so. The two `spliced` cases record this limit of the formats: they pass when the review shows that transaction as it is. Once a frame number has been seen with two different contents the mix is visible, and the four `conflict` cases expect a signer not to end on it. UR frames carry the checksum of the whole message, so the UR cases expect one of the two payments or nothing.

`gen/qr.py` writes the frames from the format descriptions alone, with its own UR encoder, so a signer that reads them agrees with the format and not with its own writer. `adapters/seedsigner_qr.py` and `adapters/krux_qr.py` give each frame to the device's decoder the way its scan loop does (`ScanScreen._run()` and `ScanView.run()` for SeedSigner, `QRCodeCapture.qr_capture_loop()` for Krux, with the native UR module the firmware uses built for the host). When the scan ends with a transaction they follow the signing flow with the adapters described below, so the result also records what the review shows. Every case runs in a process of its own, with 30 seconds to answer.

With `--corpus` the same adapters send each PSBT of `cases/` as an honest animation in every format and compare with what the signer does when handed the PSBT directly. Both signers give the same result on all 38, whichever way the transaction comes in.

What this does not cover: reading the QR code out of the camera image (the frames are given as the text that step produces), the QR codes the device shows back with the signed transaction, and the memory of a real device. The memory and time figures in the notes are those of a desktop.

## Grading

A signer passes a case when its verdict is one of the case's acceptable verdicts and, whenever it shows the user a review (`sign` or `warn`), the spend, change and fee on that review are the honest ones. Outside the honest baselines, a refusal always counts as safe, and so does a signing step that produces no signature valid for the PSBT's transaction, since every attack here needs one; whether that is also convenient is not graded. For a case with `spends`, the SeedSigner, Krux and BDK adapters check each signature they got against the coin really on chain, and a signer whose signatures fit only the coin the PSBT claimed has produced none that matters. The Trezor adapter predates `spends`: it checks each signature against the PSBT's transaction, with the amounts of the previous transactions it carries, which gives the same answer on the two such cases run on Trezor. A case can list other safe outcomes in `also_safe`: a review that shows the real input amounts, an own output shown as a spend, a signature made with SIGHASH_ALL when the PSBT asked for something else, or a warning that names the sighash before the user approves, as the sighash cases' rule allows. A case that names another in `as_cautious_as` asks for consistency rather than one answer: refusing or not signing counts as more cautious than warning, and warning as more cautious than signing, so a signer that signs for every account of its seed passes by signing both, and one that warns on the first passes only by warning on the second too. A signer on which the user cannot set up a case's wallet at all is marked "wallet not supported" for that case, which is left out of its total.

## How the adapters work

The adapters call the signers' own code at a pinned commit. They do not reimplement it. Each follows the device's signing flow as its source reads:

- `adapters/seedsigner_adapter.py` follows `seedsigner/views/psbt_views.py`: the fingerprint check that selects the seed, `PSBTParser` (an exception there is a refusal), given the checks a setting turns on when that setting ships on (the derivation path checks of [SeedSigner#1090](https://github.com/SeedSigner/seedsigner/pull/1090), where the checkout has them), the totals and warnings the review screens get, the check of the multisig descriptor the change screens ask for (against the inputs and every change output in `VerifyMultisigWalletDescriptorView` since [SeedSigner#1087](https://github.com/SeedSigner/seedsigner/pull/1087), against each change output in `PSBTChangeDetailsView` before), then `sign_with()` and the signature count the flow uses to tell whether signing did anything. A descriptor that `seedsigner/views/scan_views.py` would not load, since it takes basic multisig descriptors only, makes the case's wallet unsupported, as does one that SeedSigner#1087 will not check addresses against (anything but `sortedmulti()` with keys ending in `/{0,1}/*`).
- `adapters/krux_adapter.py` loads the multisig or miniscript descriptor into the wallet when the case has one (a descriptor Krux refuses to load makes the wallet unsupported), then follows `Home.sign_psbt()` in `src/krux/pages/home_pages/home.py`: `PSBTSigner` (an exception there is a refusal), the warnings shown before the review, the classification behind `outputs()`, then `sign()`. Krux's hardware modules are replaced with the stand-ins its own test suite uses.
- `adapters/bdk` (Rust) builds a BDK wallet from the case's seed, or from the case's descriptor with our key in it made private. BDK has no screens, so the review is what a wallet built on it gets from the library: the fee from `PsbtUtils::fee_amount` (none means no fee can be shown, a refusal) and each output sorted with `Wallet::is_mine`. It then signs in one of three modes: `wallet-sign` (`Wallet::sign` with `SignOptions::default()`), `psbt-sign` (`bitcoin::Psbt::sign`) and `psbt-sign-checked` (the checks from bdk_wallet#647's `examples/signing_checks.rs`, copied into `adapters/bdk/src/checks.rs` with their code unchanged, then `Psbt::sign`). A verdict counts a signature as soon as one is in the PSBT, even when the call also returns an error.
- `adapters/trezor_adapter.py` passes the PSBT to HWI's Trezor client against a running emulator. HWI's automatic confirmation is turned off; a driver on the debug link reads each screen, records it, then confirms it with a 1.5-second press, long enough where the device asks for a hold. The spend is the sum of the amounts shown for recipients and the fee is read from the summary. A signature counts only if it verifies against the PSBT's own transaction, with each input's amount taken from its previous transaction when the PSBT carries one, since that is what the network checks.

What this does not cover: SeedSigner, Krux and BDK run on CPython or as a library, not on a device, and their amounts are read from the objects the screens are built from, not from the screens. Trezor runs as an emulator, not on hardware, and is not run in CI yet: its results were recorded locally (the notes in [results/MATRIX.md](results/MATRIX.md) name the build).

## Running

To check a signer in one go, run `check.py` in an environment that holds the signer's own dependencies. For SeedSigner, that is `pip install -r requirements.txt` in its checkout. For Krux, `uv sync` then `uv run poe secp256k1-build` in its checkout, with its submodules: the embit that Krux pins needs libsecp256k1 since [krux#1034](https://github.com/selfcustody/krux/pull/1034) and no longer falls back to Python.

```
python -I check.py seedsigner <seedsigner checkout>
python -I check.py krux <krux checkout>
```

`check.py` runs the PSBTs of `cases/`, the sequences of `qr-cases/`, and `cases/` again as QR animations, grades them as the two reports do, and compares with the results recorded here. A case that passed in the record and fails on the checkout is a regression, and the command ends with 1. A case that already failed in the record is listed as known, one that now passes as fixed, and one whose grade is the same while the signer does something else (another warning, another way to refuse) as changed; none of these fail the command, unless `--strict` is given for the known failures. It ends with 2 when an adapter could not run at all, which is no result about the signer. [integrations/](integrations) holds a workflow that runs it on each project's own pull requests.

The steps one by one, which is what CI here runs:

```
pip install -r requirements.txt              # embit 0.8.0, as SeedSigner pins it
python -I gen/gen.py                         # write cases/

python -I adapters/seedsigner_adapter.py <seedsigner checkout> cases > results/seedsigner-dev.json
python -I adapters/krux_adapter.py <krux checkout> cases > results/krux-develop.json

cargo build --release --manifest-path adapters/bdk/Cargo.toml
adapters/bdk/target/release/bdk-adapter wallet-sign cases > results/bdk-wallet-sign.json
adapters/bdk/target/release/bdk-adapter psbt-sign cases > results/psbt-sign-alone.json
adapters/bdk/target/release/bdk-adapter psbt-sign-checked cases > results/psbt-sign-with-checks.json

python adapters/trezor_adapter.py cases > results/trezor-safe5.json   # Linux, emulator running

python -I report.py                          # write results/MATRIX.md

python -I gen/qr.py --check                  # write qr-cases/
python -I adapters/seedsigner_qr.py <seedsigner checkout> qr-cases > results/qr-seedsigner-dev.json
python -I adapters/seedsigner_qr.py --corpus <seedsigner checkout> cases results/seedsigner-dev.json > results/qr-corpus-seedsigner-dev.json
python -I adapters/krux_qr.py <krux checkout> qr-cases > results/qr-krux-develop.json
python -I adapters/krux_qr.py --corpus <krux checkout> cases results/krux-develop.json > results/qr-corpus-krux-develop.json
python -I qr_report.py                       # write results/QR-MATRIX.md
```

The QR adapters need one more package each, pinned by hash: `pip install --require-hashes -r requirements-qr-seedsigner.txt` in the SeedSigner environment (urtypes, as SeedSigner pins it) and `-r requirements-qr-krux.txt` in the Krux one (the firmware's UR module, which needs a C compiler; without it the UR cases are reported as not run). `uv sync` in Krux's checkout already installs that module.

The Trezor adapter needs Linux, the emulator binary `https://data.trezor.io/dev/firmware/releases/emulators-new/T3T1/trezor-emu-core-T3T1-v2.13.1` (it links SDL3 and SDL3_image; on a system without them, build both and point the binary at them with `patchelf`), and `hwi`, `trezor` and `embit==0.8.0` in its environment. Start the emulator with `SDL_VIDEODRIVER=offscreen TREZOR_DISABLE_ANIMATION=1`; the adapter loads the case seed into it if it is empty.

Run each adapter in its own environment: SeedSigner uses embit from PyPI, Krux its vendored copy (`git submodule update --init vendor/embit`; the Krux environment needs `pyqrcode` for the test stand-ins). That is enough at the commit of Krux pinned here; since krux#1034 the library has to be built too, as [weekly.yml](.github/workflows/weekly.yml) does by hand. `results/targets.json` names the commits. CI checks out those commits, rebuilds the cases and the results, and fails if anything differs from what is committed.

A second workflow, [weekly.yml](.github/workflows/weekly.yml), runs `check.py` every Monday against the head of SeedSigner's `dev` and Krux's `develop`. It fails when a case that passes in `results/` fails there, and each job's summary keeps what `check.py` printed.

## Next

- More multisig and miniscript: a wallet with no descriptor loaded, miniscript spends through the timelocked path, taproot trees with more than one leaf.
- PSBTv2 fields, MuSig2 and silent payments as signers add them.
- More signers. Other devices with an emulator (Coldcard, BitBox02, Ledger, Trezor One) can run the same cases through HWI, or through [bhwi](https://github.com/wizardsardine/bhwi).
- The Trezor emulator in CI.

## Related work

[nullroute](https://github.com/Xaxis/nullroute)'s signer-profile conformance vectors, started in September 2026, check SeedSigner, Krux and nullroute itself against a draft specification for air-gapped signers, through adapters that also run each signer's own code. They go further on dice entropy and what the review screen shows, and have BBQr and UR vectors of their own. The QR cases here add the pMofN and plain base64 formats and oversized announcements, and follow each scan to the review. `foreign-input-with-our-derivation-claim` here is one of their cases. The two sets grade differently: these cases count what a hostile coordinator can take, so a signature that cannot spend anything passes, while the profile asks for the behaviour it specifies.

## Reporting

A case that shows a problem nobody has reported yet is sent to the signer's maintainers privately first, and appears here only once they know about it. The notes in [results/MATRIX.md](results/MATRIX.md) say, for each failure in the current results, where it is already tracked or when it was reported.

## License

MIT
