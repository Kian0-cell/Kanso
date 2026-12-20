//! `xo-cli diff <old-config> <new-config>`

use std::path::Path;

use xo_core::{XoError, XoYamlLimits};
use xo_sub::diff_profiles;

use super::load_profile_auto;

pub fn run(old_path: &Path, new_path: &Path, json_out: bool) -> Result<(), XoError> {
    let limits = XoYamlLimits::default();
    let (old_ir, _, _, _) = load_profile_auto(old_path, &limits)?;
    let (new_ir, _, _, _) = load_profile_auto(new_path, &limits)?;
    let diff = diff_profiles(&old_ir, &new_ir);

    if json_out {
        let s = serde_json::to_string_pretty(&diff)
            .map_err(|e| XoError::Io(format!("json encode: {e}")))?;
        println!("{s}");
    } else {
        println!(
            "DIFF nodes(+{} -{} ~rename:{} ~mod:{}) groups(+{} -{} ~{}) rules(+{} -{} ~{} ={})",
            diff.nodes_added.len(),
            diff.nodes_removed.len(),
            diff.nodes_renamed.len(),
            diff.nodes_modified.len(),
            diff.groups_added.len(),
            diff.groups_removed.len(),
            diff.groups_modified.len(),
            diff.rules.added,
            diff.rules.removed,
            diff.rules.modified,
            diff.rules.unchanged,
        );
        for r in &diff.nodes_renamed {
            println!("  RENAME: {} -> {}", r.old_name, r.new_name);
        }
    }
    Ok(())
}
