//! Every artifact an earlier release wrote still reads, with the result that
//! release gave (ARCHITECTURE §12, "Persisted formats"). The corpus is
//! in `tests/compat/`; a release adds its directory there before it is tagged.

use keel_audit::{RunKey, TeardownReceipt, read_verified_prefix};
use keel_compile::PolicyArtifact;
use keel_policy::{ArtifactHash, StatefulPolicy};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Every release from v0.1.0 on. A 1.x build reads all of them.
const RELEASES: [&str; 3] = ["v0.1.0", "v0.1.1", "v1.0.0"];

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/compat")
}

fn expected(release: &Path) -> Value {
    serde_json::from_slice(&fs::read(release.join("expected.json")).unwrap()).unwrap()
}

#[test]
fn the_corpus_holds_every_release() {
    let mut present = fs::read_dir(corpus())
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    present.sort();
    assert_eq!(present, RELEASES);
}

#[test]
fn every_chain_an_earlier_release_wrote_verifies_as_it_did_then() {
    for release in RELEASES {
        let directory = corpus().join(release);
        let chains = expected(&directory)["chains"].as_object().unwrap().clone();
        assert!(!chains.is_empty(), "{release} lists no chains");
        for (case, want) in chains {
            let session = directory.join(&case);
            let key =
                RunKey::from_hex(&fs::read_to_string(session.join("audit.pub")).unwrap()).unwrap();
            let (records, status) = read_verified_prefix(&session.join("audit.ndjson"), &key)
                .unwrap_or_else(|error| panic!("{release}/{case}: {error:?}"));
            assert_eq!(
                (status.records, status.sealed, status.truncated),
                (
                    want["records"].as_u64().unwrap(),
                    want["sealed"].as_bool().unwrap(),
                    false
                ),
                "{release}/{case}"
            );
            let floor = session.join("floor.json");
            if floor.exists() {
                let value: Value = serde_json::from_slice(&fs::read(&floor).unwrap()).unwrap();
                let session_id = value["session_id"].as_str().unwrap();
                assert!(
                    keel_provenance::FloorState::load(&floor, session_id)
                        .unwrap_or_else(|error| panic!("{release}/{case} floor: {error}"))
                        .is_some()
                );
            }
            let receipt = session.join("receipt.json");
            if receipt.exists() {
                let receipt: TeardownReceipt =
                    serde_json::from_slice(&fs::read(receipt).unwrap()).unwrap();
                // Signed by the supervisor key the chain's teardown names.
                let supervisor = records
                    .iter()
                    .rev()
                    .find(|record| record.payload.event == "kernel.run-teardown")
                    .and_then(|record| record.payload.fields.get("supervisor_key"))
                    .unwrap_or_else(|| panic!("{release}/{case}: no supervisor key"));
                receipt
                    .verify(&RunKey::from_hex(supervisor).unwrap(), status.seal_hash)
                    .unwrap_or_else(|error| panic!("{release}/{case} receipt: {error:?}"));
            } else {
                // A recovered chain has an unsigned record of the recovery,
                // which names the prefix it found.
                let recovery: Value =
                    serde_json::from_slice(&fs::read(session.join("recovery.json")).unwrap())
                        .unwrap();
                assert!(!status.sealed, "{release}/{case}");
                assert_eq!(recovery["records"].as_u64(), Some(status.records));
            }
        }
    }
}

#[test]
fn every_policy_an_earlier_release_accepted_loads_with_its_hash() {
    for release in RELEASES {
        let directory = corpus().join(release);
        let want = &expected(&directory)["policy"];
        let artifact = PolicyArtifact::load(&directory.join("policy.json"))
            .unwrap_or_else(|error| panic!("{release}: {error}"));
        assert!(artifact.is_accepted().unwrap(), "{release}");
        assert_eq!(artifact.hash(), want["hash"].as_str().unwrap(), "{release}");
        assert_eq!(
            artifact.bundle_hash(),
            want["bundle_hash"].as_str().unwrap(),
            "{release}"
        );

        // The trusted runtime loads the bundle the loader writes, pinned to
        // the hash the operator accepted.
        let bundle =
            std::env::temp_dir().join(format!("keel-compat-{release}-{}", std::process::id()));
        artifact.materialize_bundle(&bundle).unwrap();
        let pinned = ArtifactHash::parse(artifact.bundle_hash()).unwrap();
        let policy = StatefulPolicy::load(&bundle, pinned)
            .unwrap_or_else(|error| panic!("{release} runtime: {error}"));
        assert_eq!(policy.artifact_hash(), pinned, "{release}");
        fs::remove_dir_all(bundle).unwrap();
    }
}
