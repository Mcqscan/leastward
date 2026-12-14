//! The core's copies of the profile's files: the profile version it states
//! and the compression dictionary built into it, against `spec/`. Here, and
//! not as unit tests, because the published crate holds no `spec/` (nor
//! `tests/`).
//!
//! Usage: `cargo test -p leastward --test profile_files`.

use std::fs;
use std::path::{Path, PathBuf};

use leastward::audit::PROFILE_VERSION;
use leastward::compression::{get_dictionary, get_dictionary_sha256, DICTIONARY_2_SHA256};

fn spec_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec")
}

#[test]
fn the_profile_version_is_the_vectors_version() {
    let version = fs::read_to_string(spec_dir().join("vectors/VERSION")).unwrap();
    assert_eq!(version.trim(), PROFILE_VERSION);
}

#[test]
fn dictionary_is_the_profile_file() {
    let profile_file = fs::read(spec_dir().join("compression/dictionary_2.bin"))
        .expect("the profile's dictionary");
    let dictionary = get_dictionary(2).expect("dictionary 2");

    assert_eq!(dictionary, profile_file.as_slice());
    assert_eq!(get_dictionary_sha256(dictionary), DICTIONARY_2_SHA256);
}
