# What your signing device proves

A short guide for people who sign Bitcoin transactions with SeedSigner, Krux or Specter DIY. It covers
what the review screen proves, what each warning means, and what to do when the device refuses.

It was written from the code of the current releases: SeedSigner 0.8.7, Krux v26.11.0 and Specter DIY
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
  wallet, from the wallet descriptor you loaded. On SeedSigner 0.8.7 the check happens on each change
  screen, and for a multisig wallet only if you load your descriptor there (see below).
- **The fee,** computed from the amounts of the coins you spend. It is right when the device could
  check those amounts. Krux tells you when it could not.

## What it does not prove

- **That the address is the one you meant to pay.** The device cannot know who you wanted to pay.
  Compare the whole address on the device with the one the recipient gave you, through a channel the
  computer does not control. Malware that swaps addresses can change the middle of an address as
  easily as its ends.
- **That your wallet software will find your change later.** Wallet software looks for your coins
  among the first addresses of your wallet. Change sent much further along is still yours, but it can
  look lost until someone searches further. Krux warns about it. Specter DIY shows the address number
  in the output's label (for instance "Savings change #12"). SeedSigner 0.8.7 does not warn.

## Warnings

### SeedSigner 0.8.7

| On the screen | What it means | What to do |
| --- | --- | --- |
| Unsupported Script Type! | The coins you spend are of an older (legacy) type the device does not fully support, and it asks you to verify your change addresses yourself. | Find each change address in the device's Address Explorer (Tools), or do not sign. |
| Full Spend! | Nothing comes back to you: all you spend goes to the recipients and the fee. | Normal if you meant to empty these coins. Otherwise, stop. |
| Your Change, with "Skip verification" (multisig) | The device offers to go on without checking this change against your wallet descriptor. | Do not skip. Choose "Verify multisig change" and load your descriptor. |
| Suspicious Transaction, Address Verification Failed | The output presented as your change is not yours. | Discard the transaction. Treat the computer as compromised. |
| Transaction Error, Signing Failed | Your seed added no signature. | Check that you chose the right seed. If you did, the transaction was not made for your wallet: stop there. |

SeedSigner's development version, not released when this was written, adds warnings before approval:
sats burned in OP_RETURN outputs, a fee above 25 % of what you send ("High Fee!"), and change sent far
beyond the addresses your coins come from. It also checks a multisig descriptor against the coins you
spend and against every change output.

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

- SeedSigner 0.8.7: `src/seedsigner/views/psbt_views.py`;
- Krux v26.11.0: `src/krux/pages/home_pages/home.py` and `src/krux/psbt.py`;
- Specter DIY v1.10.5: `src/apps/wallets/manager.py`.

What SeedSigner's development version and Krux did on each case of this repository is in
[results/MATRIX.md](../results/MATRIX.md) and [results/QR-MATRIX.md](../results/QR-MATRIX.md).
