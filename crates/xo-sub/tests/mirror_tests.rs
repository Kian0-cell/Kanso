#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use xo_sub::{DEFAULT_RULE_MIRRORS, XoRuleMirrorState};

#[test]
fn mirror_rejects_empty_and_shrink_and_supports_rollback() {
    let mut mgr = XoRuleMirrorState::default();
    assert!(
        DEFAULT_RULE_MIRRORS
            .iter()
            .all(|(_, u)| !u.contains("blackmatrix7/ios_rule_script"))
    );

    assert!(
        mgr.commit_update("v2fly-dlc", "https://m1", None, Vec::new(), 0)
            .is_err()
    );
    mgr.commit_update("v2fly-dlc", "https://m1", Some("\"v1\"".into()), b"data-v1".to_vec(), 1000)
        .unwrap();
    // >50% shrink rejected!
    let err = mgr
        .commit_update("v2fly-dlc", "https://m2", None, b"bad".to_vec(), 400)
        .unwrap_err();
    assert_eq!(err.code(), "XO_RULESET_SHRUNK");

    // Healthy update promotes v2 and retains v1 for rollback.
    mgr.commit_update("v2fly-dlc", "https://m2", Some("\"v2\"".into()), b"data-v2".to_vec(), 1100)
        .unwrap();
    assert_eq!(mgr.active.as_ref().unwrap().entry_count, 1100);
    let back = mgr.rollback().unwrap();
    assert_eq!(back.entry_count, 1000);
}
