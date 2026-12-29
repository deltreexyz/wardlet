// Shared by the CLI and GUI build scripts. No extra crates.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace = manifest.join("../..");
    emit_rerun_hints(&workspace);

    let package = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION");
    let version = match git_id(&workspace) {
        Some(id) => format!("{package} ({id})"),
        None => package,
    };
    println!("cargo:rustc-env=WARDLET_APP_VERSION={version}");
}

fn emit_rerun_hints(workspace: &Path) {
    let git_dir = workspace.join(".git");
    if git_dir.is_file() {
        println!("cargo:rerun-if-changed={}", git_dir.display());
        return;
    }
    for relative in ["HEAD", "index"] {
        let path = git_dir.join(relative);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn git_id(workspace: &Path) -> Option<String> {
    let hash = git_output(workspace, &["rev-parse", "--short", "HEAD"])?;
    if hash.is_empty() || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    if git_dirty(workspace) {
        Some(format!("{hash}-dirty"))
    } else {
        Some(hash)
    }
}

fn git_dirty(workspace: &Path) -> bool {
    match git_output(workspace, &["status", "--porcelain"]) {
        Some(status) => !status.is_empty(),
        None => false,
    }
}

fn git_output(workspace: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(workspace)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(text.trim().to_string())
}
