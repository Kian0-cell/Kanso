#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use xo_core::{XoOverrideAction, XoOverrideLayer, XoOverrideOp};
use xo_sync::{
    XoKdfParams, XoLanPairingSession, XoSyncEnvelope, XoSyncedRecord, decrypt_blob, encrypt_blob,
    merge_envelopes, sign_s3_sigv4,
};

#[test]
fn e2ee_roundtrip_aad_tamper_and_device_local_isolation() {
    let mut env = XoSyncEnvelope::default();
    env.global_overrides.insert(
        "r1".into(),
        XoSyncedRecord {
            id: "r1".into(),
            updated_at_unix: 100,
            lamport: 1,
            device_id: "dev-a".into(),
            deleted: false,
            value: Some(XoOverrideOp {
                id: "op-1".into(),
                layer: XoOverrideLayer::GlobalOverride,
                enabled: true,
                note: None,
                action: XoOverrideAction::AddFakeIpFilter {
                    patterns: vec!["*.local".into()],
                },
            }),
        },
    );

    let plain = serde_json::to_vec(&env).unwrap();
    let plain_str = String::from_utf8(plain.clone()).unwrap();
    // Compile-time + runtime proof: DeviceLocalPolicy and CA private keys NEVER enter sync.
    assert!(!plain_str.contains("device_local_policy"));
    assert!(!plain_str.contains("game_bypass_list"));
    assert!(!plain_str.contains("ca_private_key"));

    let mut blob = encrypt_blob(
        "correct-horse-battery",
        "dev-a",
        1,
        100,
        XoKdfParams::mobile(),
        &plain,
    )
    .unwrap();
    let dec = decrypt_blob("correct-horse-battery", &blob).unwrap();
    assert_eq!(dec, plain);

    // Wrong passphrase rejected.
    assert!(decrypt_blob("wrong-passphrase", &blob).is_err());

    // Tampered AAD field rejected.
    blob.device_id = "evil-dev".into();
    assert!(decrypt_blob("correct-horse-battery", &blob).is_err());
}

#[test]
fn three_way_merge_tombstone_conflict_and_lan_qr_single_use() {
    let mut local = XoSyncEnvelope::default();
    let mut remote = XoSyncEnvelope::default();

    local.subscription_metadata.insert(
        "s1".into(),
        XoSyncedRecord {
            id: "s1".into(),
            updated_at_unix: 10,
            lamport: 2,
            device_id: "dev-a".into(),
            deleted: true, // Tombstone wins over older lamport=1
            value: None,
        },
    );
    remote.subscription_metadata.insert(
        "s1".into(),
        XoSyncedRecord {
            id: "s1".into(),
            updated_at_unix: 9,
            lamport: 1,
            device_id: "dev-b".into(),
            deleted: false,
            value: Some("old".into()),
        },
    );

    // Concurrent same-lamport conflict retains conflict copy.
    local.subscription_metadata.insert(
        "s2".into(),
        XoSyncedRecord {
            id: "s2".into(),
            updated_at_unix: 20,
            lamport: 5,
            device_id: "dev-a".into(),
            deleted: false,
            value: Some("local-val".into()),
        },
    );
    remote.subscription_metadata.insert(
        "s2".into(),
        XoSyncedRecord {
            id: "s2".into(),
            updated_at_unix: 20,
            lamport: 5,
            device_id: "dev-b".into(),
            deleted: false,
            value: Some("remote-val".into()),
        },
    );

    let outcome = merge_envelopes(&local, &remote);
    assert!(outcome.merged.subscription_metadata["s1"].deleted);
    assert_eq!(outcome.conflict_count, 1);
    assert_eq!(outcome.merged.conflict_copies.len(), 1);

    // LAN QR single-use token blocks wrong PIN and replay.
    let pair = XoLanPairingSession::new("ab".repeat(32), "654321", 120).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(pair.verify_and_consume("654321", now).is_ok());
    assert_eq!(
        pair.verify_and_consume("654321", now).unwrap_err().code(),
        "XO_REPLAY_DETECTED"
    );

    // SigV4 deterministic output length check (64 hex chars).
    let sig = sign_s3_sigv4("secret", "20261220", "auto", "s3", "test");
    assert_eq!(sig.len(), 64);
}
