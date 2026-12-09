//! What authentication `/v2` adds to a client's start, measured on this
//! machine: deriving the account keys from the wallet seed (the composite
//! login key and the hash-based anchor), and signing one login.
//!
//! ```sh
//! cargo run --release -p warren-api --example auth_v2_login_cost [runs]
//! ```

use std::time::{Duration, Instant};

use warren_contract::account_keys::{HolderKeys, KeyHolder};
use warren_contract::auth_v2::{AUDIENCE_API, LoginFields, sign_login};
use warren_identity::{AccountKeys, WarrenIdentity};
use warrenguard_suite::signature::HolderSeed;

fn main() {
    let runs: u32 = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse().ok())
        .unwrap_or(20);
    let seed = [0x5a; 32];
    let subject = WarrenIdentity::from_seed(&seed).address();

    let mut derive = Duration::ZERO;
    let mut anchor = Duration::ZERO;
    let mut login = Duration::ZERO;
    for run in 0..runs {
        let started = Instant::now();
        let keys =
            AccountKeys::derive(&HolderSeed::from_bytes(seed)).expect("the account labels derive");
        derive += started.elapsed();

        let started = Instant::now();
        let alone = HolderKeys::derive_account_anchor(&HolderSeed::from_bytes(seed))
            .expect("the anchor label derives");
        anchor += started.elapsed();
        std::hint::black_box(alone);

        let started = Instant::now();
        let fields = LoginFields {
            kind: KeyHolder::Account,
            subject: &subject,
            device: None,
            audience: AUDIENCE_API,
            timestamp: 1_800_000_000 + u64::from(run),
            nonce: [7; 16],
            client: "warren-sdk-rs/0.0.1",
        };
        let signed = sign_login(keys.holder_keys().login(), &fields, &[3; 32]).expect("signed");
        login += started.elapsed();
        std::hint::black_box(signed);
    }
    let per_run = |total: Duration| total / runs;
    println!("runs: {runs}");
    println!(
        "derive account keys (composite + anchor): {:?}",
        per_run(derive)
    );
    println!("of which the anchor alone: {:?}", per_run(anchor));
    println!("sign one login: {:?}", per_run(login));
    println!("total per start: {:?}", per_run(derive + login));
}
