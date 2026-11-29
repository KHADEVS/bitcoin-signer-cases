//! Counts the signatures in a signed PSBT that are valid for the coins really on chain.
//!
//! A case lists those coins in `spends` when the PSBT misstates them, or when the coin is
//! not one the wallet owns. A signature that is not valid for that coin spends nothing.
//! This is the Rust side of `adapters/onchain.py`.

use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache};
use bdk_wallet::bitcoin::{Amount, Psbt, ScriptBuf, TxOut};
use serde_json::Value;

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

pub const NOT_FOR_THE_COIN: &str =
    "the signatures are not valid for the coin really being spent (see the case's spends)";

/// How many signatures in `signed` verify against the case's `spends`.
pub fn valid_signatures(case: &Value, signed: &Psbt) -> usize {
    let spends = case["spends"].as_array().expect("spends");
    let prevouts: Vec<TxOut> = spends
        .iter()
        .map(|s| TxOut {
            value: Amount::from_sat(s["value"].as_u64().expect("value")),
            script_pubkey: ScriptBuf::from_bytes(from_hex(
                s["script_pubkey"].as_str().expect("script_pubkey"),
            )),
        })
        .collect();
    let secp = Secp256k1::verification_only();
    let mut cache = SighashCache::new(&signed.unsigned_tx);
    let mut count = 0;
    for (i, (input, spend)) in signed.inputs.iter().zip(spends).enumerate() {
        let witness_script = spend["witness_script"]
            .as_str()
            .map(|w| ScriptBuf::from_bytes(from_hex(w)));
        let value = prevouts[i].value;
        let script_pubkey = &prevouts[i].script_pubkey;

        for (pubkey, sig) in &input.partial_sigs {
            let digest = if script_pubkey.is_p2pkh() {
                // The legacy algorithm, which commits to no amount
                cache
                    .legacy_signature_hash(i, script_pubkey, sig.sighash_type.to_u32())
                    .ok()
                    .map(|h| h.to_byte_array())
            } else {
                // Segwit v0: the script code is the witness script, or for a single key
                // the P2WPKH script of that key.
                match &witness_script {
                    Some(script) => cache
                        .p2wsh_signature_hash(i, script, value, sig.sighash_type)
                        .ok()
                        .map(|h| h.to_byte_array()),
                    None => match pubkey.wpubkey_hash() {
                        Ok(hash) => cache
                            .p2wpkh_signature_hash(
                                i,
                                &ScriptBuf::new_p2wpkh(&hash),
                                value,
                                sig.sighash_type,
                            )
                            .ok()
                            .map(|h| h.to_byte_array()),
                        Err(_) => None,
                    },
                }
            };
            if let Some(digest) = digest {
                let message = Message::from_digest(digest);
                if secp
                    .verify_ecdsa(&message, &sig.signature, &pubkey.inner)
                    .is_ok()
                {
                    count += 1;
                }
            }
        }

        if let Some(sig) = &input.tap_key_sig {
            if script_pubkey.is_p2tr() {
                let digest = cache.taproot_key_spend_signature_hash(
                    i,
                    &Prevouts::All(&prevouts[..]),
                    sig.sighash_type,
                );
                let key = XOnlyPublicKey::from_slice(&script_pubkey.as_bytes()[2..34]);
                if let (Ok(digest), Ok(key)) = (digest, key) {
                    let message = Message::from_digest(digest.to_byte_array());
                    if secp.verify_schnorr(&sig.signature, &message, &key).is_ok() {
                        count += 1;
                    }
                }
            }
        }
        for ((key, leaf_hash), sig) in &input.tap_script_sigs {
            let digest = cache.taproot_script_spend_signature_hash(
                i,
                &Prevouts::All(&prevouts[..]),
                *leaf_hash,
                sig.sighash_type,
            );
            if let Ok(digest) = digest {
                let message = Message::from_digest(digest.to_byte_array());
                if secp.verify_schnorr(&sig.signature, &message, key).is_ok() {
                    count += 1;
                }
            }
        }
    }
    count
}
