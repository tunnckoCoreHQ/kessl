//! The file of the server key on a Linux machine, in a temp folder. The tests write bytes of
//! their own in the place of a sealed server key, so no key protection and no TPM take part.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use kessl_server::machine::ServerKeyFile;
use tempfile::TempDir;

const SEALED: &[u8] = b"a sealed server key";
const NEW_SEALED: &[u8] = b"a new sealed server key";

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut files: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();

    files
}

#[test]
fn a_folder_with_no_file_holds_no_server_key_and_a_read_names_the_file() {
    let temp = TempDir::new().unwrap();
    let file = ServerKeyFile::in_folder(temp.path());

    assert!(!file.exists());
    file.refuse_existing().unwrap();

    let error = file.read().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
    let path = temp.path().join("server.key");
    let names_the_file = format!("cannot read {}: ", path.display());
    assert!(error.to_string().starts_with(&names_the_file), "{error}");
}

#[test]
fn make_folder_makes_every_missing_folder_open_only_to_the_user_and_no_file() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("kessl/default");
    let file = ServerKeyFile::in_folder(&dir);

    file.make_folder().unwrap();
    file.make_folder().unwrap();

    assert_eq!(mode_of(&temp.path().join("kessl")), 0o700);
    assert_eq!(mode_of(&dir), 0o700);
    assert!(files_in(&dir).is_empty(), "{:?}", files_in(&dir));
    assert!(!file.exists());
}

#[test]
fn make_writes_a_file_that_only_the_user_reads_and_read_gives_it_back() {
    let temp = TempDir::new().unwrap();
    let file = ServerKeyFile::in_folder(temp.path());

    file.make(SEALED).unwrap();

    assert!(file.exists());
    assert_eq!(file.read().unwrap(), SEALED);
    assert_eq!(files_in(temp.path()), ["server.key"]);
    assert_eq!(mode_of(&temp.path().join("server.key")), 0o600);
}

#[test]
fn refuse_existing_and_make_keep_a_server_key_that_is_there() {
    let temp = TempDir::new().unwrap();
    let file = ServerKeyFile::in_folder(temp.path());
    file.make(SEALED).unwrap();

    let refused = file.refuse_existing().unwrap_err();
    let path = temp.path().join("server.key");
    assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
    assert_eq!(
        refused.to_string(),
        format!("{} already exists", path.display())
    );

    let made_again = file.make(NEW_SEALED).unwrap_err();
    assert_eq!(made_again.kind(), ErrorKind::AlreadyExists);
    assert_eq!(file.read().unwrap(), SEALED);
}

#[test]
fn replace_writes_the_whole_file_in_place_of_the_old_one_and_leaves_no_other_file() {
    let temp = TempDir::new().unwrap();
    let file = ServerKeyFile::in_folder(temp.path());
    file.make(SEALED).unwrap();

    file.replace(NEW_SEALED).unwrap();

    assert_eq!(file.read().unwrap(), NEW_SEALED);
    assert_eq!(files_in(temp.path()), ["server.key"]);
    assert_eq!(mode_of(&temp.path().join("server.key")), 0o600);
}

#[test]
fn replace_writes_the_file_in_a_new_folder_with_none() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("kessl/default");
    let file = ServerKeyFile::in_folder(&dir);

    file.make_folder().unwrap();
    file.replace(SEALED).unwrap();

    assert_eq!(file.read().unwrap(), SEALED);
    assert_eq!(files_in(&dir), ["server.key"]);
    assert_eq!(mode_of(&dir.join("server.key")), 0o600);
}

#[test]
fn replace_after_a_replace_that_stopped_halfway_writes_no_byte_of_the_left_file() {
    let temp = TempDir::new().unwrap();
    let file = ServerKeyFile::in_folder(temp.path());
    file.make(SEALED).unwrap();
    let left = temp.path().join("server.key.new");
    fs::write(
        &left,
        b"a longer half of a sealed server key, from a replace that stopped",
    )
    .unwrap();

    file.replace(NEW_SEALED).unwrap();

    assert_eq!(file.read().unwrap(), NEW_SEALED);
    assert_eq!(files_in(temp.path()), ["server.key"]);
}
