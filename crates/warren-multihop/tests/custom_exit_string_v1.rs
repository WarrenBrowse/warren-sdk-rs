//! Replays the shared `vectors/custom_exit_string_v1.json` through the exit
//! string reader the SDK re-exports: every valid string reads to its fields
//! and is written back byte for byte, every invalid one is refused with the
//! reason code the file names. A failure means a client of this SDK would read
//! a pasted exit string differently from the exit that printed it.
#![cfg(feature = "pq-hpke")]

use serde::Deserialize;
use warren_multihop::exit_string::{EXIT_STRING_PREFIX, ExitString};
use warren_multihop::{ExitId, KemSuite, SigAlg};

#[derive(Deserialize)]
struct File {
    schema: String,
    prefix: String,
    valid: Vec<Valid>,
    invalid: Vec<Invalid>,
}

#[derive(Deserialize)]
struct Valid {
    name: String,
    exit_id_hex: String,
    identity_keys: Vec<IdentityKey>,
    seal_keys: Vec<SealKey>,
    exit_string: String,
}

#[derive(Deserialize)]
struct IdentityKey {
    sig_alg: u16,
    public_key_hex: String,
}

#[derive(Deserialize)]
struct SealKey {
    kem_suite: u16,
    public_key_hex: String,
}

#[derive(Deserialize)]
struct Invalid {
    name: String,
    exit_string: String,
    reason: String,
}

fn load() -> File {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/custom_exit_string_v1.json"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!("read vectors/custom_exit_string_v1.json: {e}; run `git submodule update --init`")
    });
    serde_json::from_str(&text).expect("the vector file parses")
}

#[test]
fn the_sdk_reads_and_writes_every_valid_exit_string_of_the_vector() {
    let file = load();
    assert_eq!(file.schema, "custom_exit_string/v1");
    assert_eq!(file.prefix, EXIT_STRING_PREFIX);
    assert!(!file.valid.is_empty());
    for case in &file.valid {
        let exit_id = ExitId::from_hex(&case.exit_id_hex).expect("exit id");
        let identity: Vec<(SigAlg, Vec<u8>)> = case
            .identity_keys
            .iter()
            .map(|k| {
                (
                    SigAlg::try_from(k.sig_alg).expect("registry number"),
                    hex::decode(&k.public_key_hex).expect("hex"),
                )
            })
            .collect();
        let seal: Vec<(KemSuite, Vec<u8>)> = case
            .seal_keys
            .iter()
            .map(|k| {
                (
                    KemSuite::try_from(k.kem_suite).expect("registry number"),
                    hex::decode(&k.public_key_hex).expect("hex"),
                )
            })
            .collect();

        let read = ExitString::read(&case.exit_string)
            .unwrap_or_else(|e| panic!("{}: the reader refuses it: {e}", case.name));
        assert_eq!(read.exit_id(), exit_id, "{}", case.name);
        assert_eq!(
            read.identity_keys()
                .map(|(alg, key)| (alg, key.to_vec()))
                .collect::<Vec<_>>(),
            identity,
            "{}",
            case.name
        );
        assert_eq!(
            read.seal_keys()
                .map(|(suite, key)| (suite, key.to_vec()))
                .collect::<Vec<_>>(),
            seal,
            "{}",
            case.name
        );
        assert_eq!(
            read.write(),
            case.exit_string,
            "{}: the writer moved",
            case.name
        );
    }
}

#[test]
fn the_sdk_refuses_every_invalid_exit_string_of_the_vector_with_its_reason() {
    let file = load();
    assert!(!file.invalid.is_empty());
    for case in &file.invalid {
        assert_eq!(
            ExitString::read(&case.exit_string)
                .map(|_| ())
                .map_err(|e| e.reason()),
            Err(case.reason.as_str()),
            "{}",
            case.name
        );
    }
}
