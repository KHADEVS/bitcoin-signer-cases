# What your signing device proves

A short guide for people who sign Bitcoin transactions with SeedSigner, Krux or Specter DIY. It covers
what the review screen proves, what each warning means, and what to do when the device refuses.

It was written from the code of the current releases: SeedSigner 0.8.8, Krux v26.11.0 and Specter DIY
v1.10.5. A newer release may word a warning differently or add one. The cases in this
repository test what the devices do; see [Sources](#sources).

[Version française](guide-fr.md)

## The one rule

Your computer or phone prepares the transaction, and your device signs it. Treat that computer as if
someone else might control it: malware can change what it shows you, and it can change the transaction
it sends to the device. The device's screen is the only one you can trust. Read it, and sign only what
it shows.

## What the review screen proves

- **Where the money goes, and how much.** The device reads every output of the transaction itself.
  The addresses and amounts on its screen are the ones you sign.
- **What comes back to you, once the device has checked it.** The computer can call any output
  "change". The device checks the claim: the address must derive from your seed or, for a multisig
  wallet, from the wallet descriptor you loaded. SeedSigner 0.8.8 marks a multisig wallet's change as
  "Unverified Change" when only your descriptor can confirm it (see below).
- **The fee,** computed from the amounts of the coins you spend. It is right when the device could
  check those amounts. Krux tells you when it could not. SeedSigner does not for segwit coins (taproot
  aside), because most wallet software leaves out what the check needs. The risk is a computer that makes
  you sign the same payment more than once: it can join those signatures into a payment with a much
  higher fee than any screen showed. If you are asked to sign a payment again, find out why first.

## What it does not prove

- **That the address is the one you meant to pay.** The device cannot know who you wanted to pay.
  Compare the whole address on the device with the one the recipient gave you, through a channel the
  computer does not control. Malware that swaps addresses can change the middle of an address as
  easily as its ends.
- **That your wallet software will find your change later.** Wallet software looks for your coins
  among the first addresses of your wallet. Change sent much further along is still yours, but it can
  look lost until someone searches further. Krux and SeedSigner warn about it. Specter DIY shows the
  address number in the output's label (for instance "Savings change #12").

## Warnings

### SeedSigner 0.8.8

If your SeedSigner runs 0.8.7 or older, [update it](https://github.com/SeedSigner/seedsigner/releases/tag/0.8.8) before you sign again. 0.8.8 fixes
[six cases](https://github.com/SeedSigner/seedsigner/tree/dev/docs/security_advisories/0.8.8)
where the review screen could be wrong about where part of the money goes, and it words its warnings
differently.

| On the screen | What it means | What to do |
| --- | --- | --- |
| Unverified Change, or Unverified Self-Transfer (multisig) | One of the keys of this address is yours. The device cannot tell whose the other keys are. | Do not skip. Choose "Verify multisig change" (or "Verify multisig addr") and scan the descriptor you saved when you set up the wallet, not the copy your computer shows you now. |
| Wrong Descriptor, Descriptor Mismatch | The descriptor you scanned is not the one of the wallet this transaction spends from. | Go back and scan the descriptor you saved when you set up the wallet. If that one is refused too, discard the transaction. |
| An amount in sats, then "This transaction burns these sats in OP_RETURN outputs." | These coins go to an output that nobody can ever spend. | Stop, unless you meant to destroy that amount. |
| High Fee! | The fee is more than 25 % of what you send. | Stop unless that is the fee you meant to pay. |
| Full Spend! | Nothing comes back to you: all you spend goes to the recipients and the fee. | Normal if you meant to empty these coins. Otherwise, stop. |
| Distant Address | Change, or a transfer to yourself, goes to an address more than 10,000 positions beyond the coins you spend. | Do not sign unless you chose that address yourself. |
| Suspicious Transaction, with "Likely an Attack!", "Unsafe Derivation Path" or "Address Verification Failed" | What the computer says about the transaction does not match the transaction: change that does not go back to your wallet, a key or a script that is not the right one, amounts that cannot be checked. You can only discard it. | Discard the transaction. Treat the computer as compromised. |
| Transaction Problem | The transaction is badly built, or of a kind the device does not accept. You can only discard it. | Discard it, then see [When the device refuses](#when-the-device-refuses). |
| Seed Can't Sign | None of the coins being spent belong to the seed you chose. | Choose the right seed. If you did, the transaction was not made for your wallet: stop there. |
| Transaction Error, Signing Failed | Your seed added no signature. | Check that you chose the right seed. If you did, stop there. |

### Krux v26.11.0

Each warning ends with "Proceed?". Answer no unless you know why it appeared.

| On the screen | What it means | What to do |
| --- | --- | --- |
| Wallet output descriptor not found. Some checks cannot be performed. | A multisig or miniscript wallet without its descriptor loaded: Krux cannot recognize your change. | Load your wallet descriptor first, then sign. |
| Path mismatch, with "Wallet:" and "PSBT:" lines | The coins you spend belong to another account or address type than the wallet loaded on the device. | Load the matching wallet, or stop. |
| Fingerprint unset in PSBT | The transaction does not name your key's fingerprint, and Krux fills it in to sign. This happens when the wallet was added to the computer from an xpub alone. | Go on if you set your wallet up that way. Otherwise, stop. |
| Unverified input amounts! The fee shown may be lower than the real fee. | The transaction spends two or more coins without their previous transactions, so their amounts are only the computer's word. | Have your wallet software include the previous transactions, then start again. |
| Distant address! … Your wallet may not find it. | Change, or a transfer to yourself, goes to an address more than 1,000 positions beyond the coins you spend. | Do not sign unless you chose that address yourself. |
| High fees! x% of the amount. | The fee is 10 % or more of what you send. | Stop unless that is the fee you meant to pay. |

### Specter DIY v1.10.5

| On the screen | What it means | What to do |
| --- | --- | --- |
| Unknown wallet in inputs! … we can't verify change address. | Some coins you spend do not belong to a wallet the device knows, so it cannot check what comes back to you. | Stop unless you know where these coins come from. |
| Mixed inputs from different wallets! (or: Multiple unknown inputs may be from different wallets!) | The transaction spends coins of more than one wallet. | Stop unless you did it on purpose. |
| Invalid change metadata! | The computer presented an output as your change, and it is not. | Do not sign. Treat the computer as compromised. |
| This output goes to your wallet's change address …, but the transaction contains unknown inputs. | The output is yours, but the device cannot count it as change here, so it shows it as a payment to your wallet. | Go on only if you know every coin being spent. |
| Custom SIGHASH flags are used! | A signature with these flags lets someone else change parts of the transaction after you sign. | Choose the "Only sign …" button, which keeps the default flags, or "Cancel", unless you know why the flags are there. |
| The transaction is already signed! | Every input already carries a signature. | There is nothing to add. Do not go on. |

## When the device refuses

A refusal means the device found the transaction inconsistent: amounts that do not match the coins
being spent, a change output that is not yours, a key that does not belong to the wallet.

- Do not try to get it signed another way: another device, another app, an older version, a setting
  turned off.
- Start again from the computer: build the transaction again, and check the wallet software and where
  it was downloaded from.
- If it happens again with a transaction you built yourself on a computer you trust, tell the device's
  maintainers ([SeedSigner](https://github.com/SeedSigner/seedsigner),
  [Krux](https://github.com/selfcustody/krux),
  [Specter DIY](https://github.com/cryptoadvance/specter-diy)).

## Before you approve

1. The whole recipient address matches the one you were given, checked on another channel.
2. The amount sent and the fee are what you expect.
3. What comes back to you shows as change on the device, not as a payment.
4. You understand every warning you saw.
5. If in doubt, do not sign. Coins that stay in your wallet are safe.

## Sources

The warnings were read in each device's code at the version named:

- SeedSigner 0.8.8: `src/seedsigner/views/psbt_views.py` and `src/seedsigner/models/psbt_parser.py`;
- Krux v26.11.0: `src/krux/pages/home_pages/home.py` and `src/krux/psbt.py`;
- Specter DIY v1.10.5: `src/apps/wallets/manager.py`.

What SeedSigner 0.8.8 and Krux v26.11.0 did on each case of this repository is in
[results/MATRIX.md](../results/MATRIX.md) and [results/QR-MATRIX.md](../results/QR-MATRIX.md).
