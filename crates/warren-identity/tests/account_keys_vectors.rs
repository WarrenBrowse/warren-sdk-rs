//! Replays `vectors/key_derivation_v1.json` (frozen, decision D15): the
//! account keys a recovery phrase derives, through the identity the SDK
//! builds from that phrase.

use serde::Deserialize;
use warren_identity::WarrenIdentity;

#[derive(Deserialize)]
struct File {
    schema: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    mnemonic: String,
    address_key_public_hex: String,
    composite: Key,
    account_anchor: Key,
}

#[derive(Deserialize)]
struct Key {
    public_key_hex: String,
}

fn load() -> File {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/key_derivation_v1.json"
    );
    let raw = std::fs::read_to_string(path).expect("read vectors/key_derivation_v1.json");
    serde_json::from_str(&raw).expect("parse vectors/key_derivation_v1.json")
}

#[test]
fn one_mnemonic_derives_the_vector_composite_and_anchor_public_keys() {
    let file = load();
    assert_eq!(file.schema, "key_derivation/v1");
    assert!(!file.vectors.is_empty());

    for vector in file.vectors {
        let identity = WarrenIdentity::from_mnemonic(&vector.mnemonic).expect("a valid phrase");
        let keys = identity.account_keys().unwrap_or_else(|| {
            panic!(
                "{}: an identity read from a phrase holds its account keys",
                vector.name
            )
        });

        assert_eq!(
            hex::encode(identity.public_key()),
            vector.address_key_public_hex,
            "{}: address key",
            vector.name
        );
        assert_eq!(
            hex::encode(keys.login_public_key().as_bytes()),
            vector.composite.public_key_hex,
            "{}: composite login key",
            vector.name
        );
        assert_eq!(
            hex::encode(keys.anchor_public_key().as_bytes()),
            vector.account_anchor.public_key_hex,
            "{}: account anchor",
            vector.name
        );
    }
}
