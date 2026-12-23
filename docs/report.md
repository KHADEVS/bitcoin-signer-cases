# Report, 23 December 2026

The numbers of this repository five weeks after it went public on 18 November 2026: what the cases
cover, what each signer does on them, what changed upstream, and what did not. Every result here comes
from this repository's adapters, run on the commits named in [results/targets.json](../results/targets.json)
or on a commit named in the text, and every link goes to a project's public record.

## What the repository holds

| | 18 November 2026 | 23 December 2026 |
| --- | --- | --- |
| PSBT cases | 19 | 38 |
| QR sequences | none | 44, plus the 38 PSBT cases sent as QR codes in each of four formats |
| Signers with public results | SeedSigner, Krux | SeedSigner, Krux, BDK in three ways, Trezor Safe 5 on its emulator |
| One command to check a checkout | none | `check.py`, with workflow templates in [integrations/](../integrations) |
| Runs against the development branches | none | every Monday, SeedSigner `dev` and Krux `develop` ([weekly.yml](../.github/workflows/weekly.yml)) |
| Guide for people who sign | none | [in English](guide.md) and [in French](guide-fr.md) |

The cases added since 18 November ask which script an input's signature is really for (four cases),
treat inputs from another account of the seed (four), cover the other wallet types Krux and BDK can
load (legacy and nested segwit multisig, taproot multisig and miniscript, each with a change attack, and
inputs from two multisig wallets: eight), hide the change under the path of a dust input (one), and take
two attacks from the advisories published with SeedSigner 0.8.8: a multisig change with the wallet's own
keys in another order, and a forged descriptor that vouches for the attacker's change.
Since 29 November, a case can name the coin really on chain behind each input, and the SeedSigner, Krux
and BDK adapters check each signature against it: a signature that cannot spend anything is not counted
as a loss.

## Results

| Signer, code tested | PSBT cases passed | QR sequences passed |
| --- | --- | --- |
| SeedSigner 0.8.8 | 32 of 34, and 4 cases on wallet types it cannot load | 38 of 44 |
| Krux v26.11.0 | 36 of 38 | 44 of 44 |
| BDK 3.2.0, `Wallet::sign` | 36 of 38 | |
| rust-bitcoin `Psbt::sign` alone | 31 of 38 | |
| `Psbt::sign` after the checks of bdk_wallet#647 | 36 of 38 | |
| Trezor Safe 5, emulator of firmware 2.13.1 | 18 of 19; the 19 newer cases are not run | |

The QR sequences concern the two devices that read transactions from a camera. Both give the same result
on all 38 PSBT cases whichever way the transaction comes in: directly, or as QR codes in any of the four
formats. Details for each cell are in [results/MATRIX.md](../results/MATRIX.md) and
[results/QR-MATRIX.md](../results/QR-MATRIX.md).

The development branches have not moved away from these results. The weekly runs of 15 and 21 December
found no regression: on SeedSigner `dev` (`2cd00e2`, then `cffdf24`) and on Krux `develop` (`239e065`,
then `5549f04`), the same cases pass and fail as on the releases above. Run by hand on 23 December, Krux
`develop` at `b28df71` gives the recorded results on all 38 cases.

[SeedSigner 0.8.8](https://github.com/SeedSigner/seedsigner/releases/tag/0.8.8), released on
9 December, is the first release with the PSBT checks merged since September. Its results are those of
the development commit tested before, `6295ac0`. The project published
[six advisories](https://github.com/SeedSigner/seedsigner/tree/dev/docs/security_advisories/0.8.8)
on what earlier releases could show wrongly. None of them came from a report of this repository. Two of
them had no equivalent here and are now cases. Just before the fix,
[SeedSigner#1087](https://github.com/SeedSigner/seedsigner/pull/1087), the code signs
`multisig-forged-descriptor-vouches-for-change` and shows the attacker's 390,000 sat as change; 0.8.8
refuses the descriptor. `multisig-change-with-unsorted-keys` was already refused then, since the case
loads the wallet's real descriptor: 0.8.8 refuses it without needing one.

On the 19 cases of 18 November, SeedSigner went from 17 to 18 and Krux from 18 to 19 within ten days,
through [SeedSigner#1043](https://github.com/SeedSigner/seedsigner/pull/1043) and
[krux#1000](https://github.com/selfcustody/krux/pull/1000). Nothing has changed on them since.

What a Krux user gets by updating, measured on today's 38 cases with the same adapter: v26.09.0 passes 32,
v26.11.0 passes 36. The four cases that changed:

- `change-at-huge-index`: [krux#1000](https://github.com/selfcustody/krux/pull/1000), from this
  repository's report (below).
- `input-witness-script-under-p2wpkh`: v26.09.0 signs with a signature valid for the shared coin.
  Closed by [embit#191](https://github.com/diybitcoinhardware/embit/pull/191), in the embit Krux vendors.
- `input-from-another-account-origin-in-taproot-map`: closed by
  [embit#189](https://github.com/diybitcoinhardware/embit/pull/189).
- `baseline-p2tr-multisig`: v26.09.0 refuses an honest taproot multisig spend when the PSBT carries
  global xpubs. Fixed by [krux#963](https://github.com/selfcustody/krux/pull/963).

## What changed upstream

### Fixed after a report from this work

- **Krux.** Change sent to an address far beyond the wallet's window was signed with no warning, so the
  wallet software could miss it later. Reported to the maintainers privately on 18 November 2026. They
  confirmed it and asked for a public issue, [krux#999](https://github.com/selfcustody/krux/issues/999).
  [krux#1000](https://github.com/selfcustody/krux/pull/1000), written by another contributor and merged
  on 21 November after a point raised in its review was fixed, shows the path of each of the wallet's own
  outputs and warns about a distant address. It shipped in
  [Krux v26.11.0](https://github.com/selfcustody/krux/releases/tag/v26.11.0) on 2 December 2026, whose
  release notes list this repository's author among the security researchers they thank.
- **Electrum.** Since Trezor firmware 2.8.7 (January 2025), a multisig wallet's own change could be
  shown on the device as a payment to confirm, because Electrum did not mark the keys as sorted.
  The cause, found while adding Trezor here, was posted on
  [electrum#9779](https://github.com/spesmilo/electrum/issues/9779) on 21 November 2026. An Electrum
  maintainer fixed it the next day in [electrum#11180](https://github.com/spesmilo/electrum/pull/11180).

### Proposed, waiting

- [bitcoin-core/HWI#865](https://github.com/bitcoin-core/HWI/pull/865): the same fix for HWI, through
  which Bitcoin Core, Specter or Nunchuk users sign on a Trezor. Opened on 20 November 2026, no review
  yet.
- [bdk_wallet#676](https://github.com/bitcoindevkit/bdk_wallet/issues/676): a check for wallets that sign
  PSBTs built by someone else, from the case `multisig-forged-descriptor-vouches-for-change`. Sent to the
  BDK maintainers privately on 10 December 2026; they asked for a public issue, opened on 12 December. No
  answer on it yet.

### Reviews, with the cases run on the change

- [embit#190](https://github.com/diybitcoinhardware/embit/pull/190), embit signs only with a key the
  input's script uses: tested and acknowledged on 29 November, merged into embit's `hardened` branch on
  23 December (`0c9dc7b`). Run that day under Krux `develop` at `b28df71`, which does not pin it yet: the
  signature that could spend nothing in `foreign-input-with-our-derivation-claim` is no longer made, and
  the other 37 cases do not change.
- [embit#196](https://github.com/diybitcoinhardware/embit/pull/196), the PSBTv2 tests on MicroPython:
  tested on MicroPython 1.11 and acknowledged on 1 December, brought into `hardened` on 13 December.
- [SeedSigner#1090](https://github.com/SeedSigner/seedsigner/pull/1090), derivation paths checked before
  signing: the one case it changes, on 1 December.
- [krux#1034](https://github.com/selfcustody/krux/pull/1034), Krux moves to libsecp256k1: the 36 cases of
  that day and their 26 signatures compared before and after, tested and acknowledged on 5 December,
  merged on 10 December.
- [selfcustody/MaixPy#61](https://github.com/selfcustody/MaixPy/pull/61), the firmware side of
  krux#1034: what the old build configured that the new one leaves out, read in the sources, on
  6 December.
- [krux#1020](https://github.com/selfcustody/krux/pull/1020), Krux reads an input's key origins from both
  PSBT maps before it decides whether a path matches the wallet: tested and acknowledged on 17 December.
  A guard another reviewer had suggested that day was measured on the cases too: it drops a warning about
  a key that never signs and keeps the fix. The author added it the next day. Run again at that head,
  `4781e18`, on 23 December: 37 of the 38 cases pass, against 36 on `develop`.

### Not adopted, not done

- No project runs the check in its own CI yet. `check.py` and the workflow templates are here; the pull
  requests that would add them to SeedSigner, Krux and Specter DIY are not opened yet.
- Specter DIY is not in the public results yet.
- No result has been confirmed on a real device. SeedSigner, Krux and BDK run their own code on a
  desktop, and Trezor runs as its emulator.
- The Trezor emulator has not run the 19 cases added from 29 November on, and it does not run in CI.
- On [bdk_wallet#647](https://github.com/bitcoindevkit/bdk_wallet/pull/647), the suggestion to publish its
  two signing checks as functions a wallet can call was declined: the maintainers expect rust-psbt to
  cover them. The pull request was merged on 2 December.
- bdk_wallet 4.0.0-alpha.0, published on 11 December, has not been run. The BDK columns are those of
  10 December.
- The pull request written for krux#999 was not opened: krux#1000, opened first by another contributor,
  covered the same ground.

### Failures left, and where each one stands

| Signer | Case | Where it stands |
| --- | --- | --- |
| SeedSigner 0.8.8 | `segwit-v0-inputs-without-prev-tx` | Documented in `PSBTParser` as a known limitation |
| SeedSigner 0.8.8 | `change-follows-dust-at-nonstandard-path` | Refused by [SeedSigner#1090](https://github.com/SeedSigner/seedsigner/pull/1090), open |
| SeedSigner 0.8.8 | the four QR `conflict` cases | No open pull request changes this. nullroute's `conflicting-repeat` vector records the same behaviour for BBQr |
| SeedSigner 0.8.8 | `ur-ten-million-fragments`, `ur-mixed-frame-of-ten-million` | Bounded by [SeedSigner#970](https://github.com/SeedSigner/seedsigner/pull/970), open since August 2026 |
| Krux v26.11.0 | `input-tapscript-leaf-with-our-key` | Refused by [krux#1015](https://github.com/selfcustody/krux/pull/1015), open |
| Krux v26.11.0 | `taproot-input-from-another-account-origin-in-bip32-map` | Warned about by [krux#1020](https://github.com/selfcustody/krux/pull/1020), open: the case passes at its head of 18 December |
| BDK 3.2.0, `Wallet::sign` | `input-tapscript-leaf-with-our-key` | The documented default, `TapLeavesOptions::All`, which a wallet can turn off |
| `Psbt::sign` after the checks of bdk_wallet#647 | `input-tapscript-leaf-with-our-key` | Signed as by `Psbt::sign` alone: the two checks look at input amounts and sighash types |
| BDK 3.2.0, and `Psbt::sign` after the checks of bdk_wallet#647 | `multisig-forged-descriptor-vouches-for-change` | Left to the wallet: BDK does not check that the inputs it signs belong to the wallet's descriptor. Checking each input's script with `Wallet::is_mine` before signing stops this case and `input-tapscript-leaf-with-our-key`, and the eight honest spends are still signed. Public issue [bdk_wallet#676](https://github.com/bitcoindevkit/bdk_wallet/issues/676), open since 12 December, no answer yet |
| `Psbt::sign` alone | seven cases | A low-level call, not a wallet. With the checks of bdk_wallet#647 in front of it, two failures are left (the rows above) |
| Trezor Safe 5 | `baseline-p2wsh-multisig`, the wallet's own change shown as a payment | [bitcoin-core/HWI#865](https://github.com/bitcoin-core/HWI/pull/865), open |

## Related work

[nullroute](https://github.com/Xaxis/nullroute)'s signer-profile conformance vectors, started in
September 2026, cover part of the same ground for SeedSigner and Krux, with QR vectors of their own.
[Related work](../README.md#related-work) in the README says how the two sets differ.

## How these numbers were made

- Every case is built from the BIP-39 test mnemonic, on testnet. No case touches real funds.
- CI checks out the pinned commits, rebuilds the cases and the results, and fails if anything differs from
  what is committed. Trezor is the exception: its results were recorded locally.
- Every Monday, another workflow runs `check.py` against the head of SeedSigner's `dev` and Krux's
  `develop`, and fails if a case that passes here fails there.
- A case that shows a problem nobody has reported goes to the maintainers privately first, and is
  published once they know about it.
