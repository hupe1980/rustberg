//! What the workflows promise about supply chain, checked as text: a moving tag
//! in a workflow is somebody else's write access to this repository's releases.

use std::path::Path;

fn workflows() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    // The published crate carries no workflows, and its tests must still pass.
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "yml" || e == "yaml"))
        .map(|path| {
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&path).unwrap(),
            )
        })
        .collect()
}

/// The lines of one job: from `  name:` to the next key at the same depth.
fn job(workflow: &str, name: &str) -> String {
    let header = format!("  {name}:");
    workflow
        .lines()
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with("   ") || line.starts_with("  #"))
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `owner/action@<40 hex digits> # v1.2.3` — or a named channel, for an action
/// that publishes branches rather than releases.
fn is_pinned(reference: &str) -> bool {
    if reference.starts_with("./") {
        return true;
    }
    let Some((pin, comment)) = reference.split_once(" # ") else {
        return false;
    };
    let Some((action, commit)) = pin.split_once('@') else {
        return false;
    };
    commit.len() == 40
        && commit.chars().all(|c| c.is_ascii_hexdigit())
        && (comment.starts_with('v') || (action == "dtolnay/rust-toolchain" && comment == "master"))
}

#[test]
fn every_action_is_pinned_by_commit() {
    let unpinned: Vec<String> = workflows()
        .iter()
        .flat_map(|(file, text)| {
            text.lines().enumerate().filter_map(move |(i, line)| {
                let reference = line.trim_start().trim_start_matches("- ");
                let reference = reference.strip_prefix("uses:")?.trim();
                (!is_pinned(reference)).then(|| format!("{file}:{}: {reference}", i + 1))
            })
        })
        .collect();
    assert!(
        unpinned.is_empty(),
        "pin these as `action@<commit> # vX.Y.Z`:\n{}",
        unpinned.join("\n")
    );
}

/// The job that can mint a crates.io token runs nobody else's code: no npm
/// install, and no compile, which runs every dependency's build script.
#[test]
fn the_publish_job_runs_no_third_party_build() {
    let Some((_, release)) = workflows().into_iter().find(|(f, _)| f == "release.yml") else {
        return;
    };
    let publish = job(&release, "publish");
    assert!(publish.contains("id-token: write"), "{publish}");
    assert!(!publish.contains("npm"), "{publish}");
    let cargo: Vec<&str> = publish.lines().filter(|l| l.contains("cargo ")).collect();
    assert!(!cargo.is_empty(), "{publish}");
    for line in cargo {
        assert!(
            line.contains("cargo publish") && line.contains("--no-verify"),
            "{line}"
        );
    }

    // And no other job holds that right.
    assert_eq!(release.matches("id-token: write").count(), 1);
}

/// Nothing leaves the building before the tests ran on the tagged commit.
#[test]
fn nothing_is_released_untested() {
    let Some((_, release)) = workflows().into_iter().find(|(f, _)| f == "release.yml") else {
        return;
    };
    for (name, needs) in [
        ("docker", &["test", "build"][..]),
        ("release", &["test", "build", "docker", "package"]),
    ] {
        let job = job(&release, name);
        let line = job
            .lines()
            .find_map(|l| l.trim().strip_prefix("needs: ["))
            .unwrap_or_else(|| panic!("{name} needs nothing"));
        let listed: Vec<&str> = line.trim_end_matches(']').split(", ").collect();
        for need in needs {
            assert!(
                listed.contains(need),
                "{name} does not need {need}: {listed:?}"
            );
        }
    }
}
