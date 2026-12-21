#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Fixture, Keys, cases};
use dfh_session::testkit::{sample_session, skip};
use dfh_session::{EntryType, Level, Report, Session, SessionError, Signing, VERIFY_PY, VerifyOptions, export, verify};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

/// The first file called `name` in an absolute `PATH` entry.
fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).filter(|dir| dir.is_absolute()).map(|dir| dir.join(name)).find(|file| file.is_file())
}

/// How `verify.py` is run: always `python3 -I`, from a working directory of its own.
struct Run<'a> {
    python: &'a Path,
    script: &'a Path,
    args: Vec<OsString>,
    gnupghome: Option<&'a Path>,
    /// replaces `PATH`, so that no gpg can be found
    path: Option<&'a Path>,
    cwd: &'a Path,
}

struct Output {
    stdout: String,
    stderr: String,
    code: i32,
}

impl Run<'_> {
    fn run(&self) -> Output {
        self.run_isolated(true)
    }

    /// `isolated: false` runs `python3 verify.py` as a user who skips `-I` would.
    fn run_isolated(&self, isolated: bool) -> Output {
        let mut command = Command::new(self.python);
        if isolated {
            command.arg("-I");
        }
        command.arg(self.script).args(&self.args).current_dir(self.cwd);
        match self.gnupghome {
            Some(home) => command.env("GNUPGHOME", home),
            None => command.env_remove("GNUPGHOME"),
        };
        if let Some(path) = self.path {
            command.env("PATH", path);
        }
        let output = command.output().expect("python3 runs");
        Output {
            stdout: String::from_utf8(output.stdout).expect("verify.py prints UTF-8"),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            code: output.status.code().expect("verify.py exits with a code"),
        }
    }
}

impl Output {
    fn codes(&self, level: &str) -> BTreeSet<String> {
        self.findings().into_iter().filter(|(found, _)| found == level).map(|(_, code)| code).collect()
    }

    /// `(level, code)` of every finding line, in order.
    fn findings(&self) -> Vec<(String, String)> {
        self.stdout
            .lines()
            .filter_map(|line| {
                let (level, rest) = line.split_once(' ')?;
                let code = rest.split_once(':')?.0;
                matches!(level, "FAIL" | "WARN" | "NOTE").then(|| (level.to_string(), code.to_string()))
            })
            .collect()
    }

    fn last_line(&self) -> &str {
        self.stdout.lines().last().unwrap_or_default()
    }
}

fn codes(report: &Report, level: Level) -> BTreeSet<String> {
    report.findings.iter().filter(|finding| finding.level == level).map(|finding| finding.code.to_string()).collect()
}

/// Each rendered line reduced to what both verifiers must agree on: the level and code of a finding (messages may
/// word things differently), a signer note, `OK seal` lines and the `RESULT` line in full.
fn skeleton(rendered: &str) -> Vec<String> {
    rendered
        .lines()
        .map(|line| {
            let keep_whole =
                line.starts_with("OK seal ") || line.starts_with("RESULT ") || line.starts_with("NOTE signer:");
            if keep_whole { line.to_string() } else { line.split_once(':').map_or(line, |(head, _)| head).to_string() }
        })
        .collect()
}

/// A copy of `VERIFY_PY` in a folder of its own.
fn script(dir: &Path) -> PathBuf {
    let path = dir.join("verify.py");
    std::fs::write(&path, VERIFY_PY).unwrap();
    path
}

fn case(name: &str) -> common::Case {
    cases().into_iter().find(|case| case.name == name).unwrap()
}

#[test]
fn verify_py_reaches_the_same_verdict_as_verify_on_every_case() {
    let Some(python) = which("python3") else {
        return skip("verify_py_reaches_the_same_verdict_as_verify_on_every_case", "python3");
    };
    let Some(keys) = Keys::new() else {
        return skip("verify_py_reaches_the_same_verdict_as_verify_on_every_case", "gpg");
    };
    let scratch = TempDir::new().unwrap();
    let script = script(scratch.path());
    let no_gpg = scratch.path().join("empty-path");
    let cwd = scratch.path().join("cwd");
    std::fs::create_dir(&no_gpg).unwrap();
    std::fs::create_dir(&cwd).unwrap();
    for case in cases() {
        let fixture = Fixture::build(&keys, &case);
        let report = verify(&fixture.session_dir, &fixture.options()).unwrap();
        let mut args: Vec<OsString> = vec![fixture.session_dir.clone().into()];
        if let Some(seal_dir) = &fixture.seal_dir {
            args.extend(["--seal-dir".into(), seal_dir.clone().into()]);
        }
        let mut run = Run {
            python: &python,
            script: &script,
            args,
            gnupghome: fixture.gpg_home.as_deref(),
            path: fixture.gpg_home.is_none().then_some(no_gpg.as_path()),
            cwd: &cwd,
        };
        let plain = run.run();
        let name = case.name;
        let shown = format!("rust:\n{}python:\n{}{}", report.render(true), plain.stdout, plain.stderr);
        assert_eq!(plain.stderr, "", "{name}: verify.py wrote to stderr\n{shown}");
        assert_eq!(plain.codes("FAIL"), codes(&report, Level::Fail), "{name}: failures\n{shown}");
        assert_eq!(plain.codes("WARN"), codes(&report, Level::Warn), "{name}: warnings\n{shown}");
        assert_eq!(plain.code, report.exit_code(), "{name}: exit code\n{shown}");
        assert_eq!(skeleton(&plain.stdout), skeleton(&report.render(false)), "{name}: findings in order\n{shown}");

        run.args.push("--verbose".into());
        let verbose = run.run();
        assert_eq!(skeleton(&verbose.stdout), skeleton(&report.render(true)), "{name}: verbose\n{}", verbose.stdout);
        assert_eq!(verbose.code, report.exit_code(), "{name}: verbose exit code");
    }
}

/// A signed export of the untouched fixture.
fn signed_export(keys: &Keys) -> (Fixture, TempDir, PathBuf) {
    let fixture = Fixture::build(keys, &case("untouched"));
    let out_root = TempDir::new().unwrap();
    let out = out_root.path().join("export");
    let outcome = export(&fixture.session_dir, &out, &fixture.signing()).unwrap();
    assert_eq!(outcome.out_dir, out);
    assert!(outcome.manifest_signed);
    assert_eq!(outcome.signers, vec![keys.signer.fingerprint()]);
    (fixture, out_root, out)
}

#[test]
fn an_export_is_a_folder_that_verifies_on_its_own() {
    let Some(python) = which("python3") else {
        return skip("an_export_is_a_folder_that_verifies_on_its_own", "python3");
    };
    let Some(sha256sum) = which("sha256sum") else {
        return skip("an_export_is_a_folder_that_verifies_on_its_own", "sha256sum");
    };
    let Some(keys) = Keys::new() else { return skip("an_export_is_a_folder_that_verifies_on_its_own", "gpg") };
    let (fixture, _out_root, out) = signed_export(&keys);
    let fingerprint = keys.signer.fingerprint();
    for file in ["session/log.jsonl", &format!("keys/{fingerprint}.asc"), "MANIFEST.sha256", "MANIFEST.sha256.asc"] {
        assert!(out.join(file).is_file(), "{file} is in the export");
    }
    assert!(
        std::fs::read_to_string(out.join("keys").join(format!("{fingerprint}.asc")))
            .unwrap()
            .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    );
    assert_eq!(std::fs::read(out.join("verify.py")).unwrap(), VERIFY_PY.as_bytes());

    let manifest = std::fs::read_to_string(out.join("MANIFEST.sha256")).unwrap();
    let paths: Vec<&str> = manifest.lines().map(|line| line.split_once("  ").unwrap().1).collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted, "the manifest is sorted by path");
    assert!(paths.contains(&"verify.py") && paths.contains(&"session/log.jsonl"), "{manifest}");
    assert!(!paths.iter().any(|path| path.starts_with("MANIFEST")), "{manifest}");
    let checked =
        Command::new(sha256sum).args(["-c", "--quiet", "MANIFEST.sha256"]).current_dir(&out).output().unwrap();
    assert!(checked.status.success(), "{}", String::from_utf8_lossy(&checked.stdout));

    let report = verify(&out, &fixture.options()).unwrap();
    assert!(report.render(false).ends_with("RESULT OK entries=6 seals=3\n"), "{}", report.render(true));

    let elsewhere = TempDir::new().unwrap();
    let script = out.join("verify.py");
    let seal_dir = fixture.seal_dir.clone().unwrap();
    let run = Run {
        python: &python,
        script: &script,
        args: vec!["--seal-dir".into(), seal_dir.into()],
        gnupghome: fixture.gpg_home.as_deref(),
        path: None,
        cwd: elsewhere.path(),
    };
    let output = run.run();
    assert_eq!(
        (output.last_line(), output.code),
        ("RESULT OK entries=6 seals=3", 0),
        "{}{}",
        output.stdout,
        output.stderr
    );
}

#[test]
fn export_seals_first_with_the_reason_export() {
    let Some(keys) = Keys::new() else { return skip("export_seals_first_with_the_reason_export", "gpg") };
    let (fixture, _out_root, out) = signed_export(&keys);
    let local = fixture.local_seals();
    assert_eq!(local.len(), 3);
    let newest = std::fs::read_to_string(local.last().unwrap()).unwrap();
    assert!(newest.contains("\"reason\":\"export\"") && newest.contains("\"tree_size\":6"), "{newest}");
    let name = local.last().unwrap().file_name().unwrap();
    assert_eq!(std::fs::read_to_string(out.join("session").join("seals").join(name)).unwrap(), newest);
    assert!(fixture.copy_of(local.last().unwrap()).is_file(), "the export seal is copied to the seal folder");
}

#[test]
fn a_file_changed_after_export_fails_the_manifest() {
    let Some(python) = which("python3") else {
        return skip("a_file_changed_after_export_fails_the_manifest", "python3");
    };
    let Some(keys) = Keys::new() else { return skip("a_file_changed_after_export_fails_the_manifest", "gpg") };
    let changed: [fn(&Path, &str); 3] = [
        |out, fingerprint| common::append(&out.join("keys").join(format!("{fingerprint}.asc")), b"\n"),
        |out, _| std::fs::write(out.join("session").join("notes.txt"), b"added later").unwrap(),
        |out, _| {
            let blob = hex::encode(Sha256::digest(common::BLOB));
            std::fs::remove_file(out.join("session").join("blobs").join(blob)).unwrap()
        },
    ];
    let elsewhere = TempDir::new().unwrap();
    for (n, change) in changed.iter().enumerate() {
        let (fixture, _out_root, out) = signed_export(&keys);
        change(&out, &keys.signer.fingerprint());
        let report = verify(&out, &fixture.options()).unwrap();
        let expected: BTreeSet<String> = if n == 2 {
            ["blob_missing", "manifest_mismatch"].map(String::from).into()
        } else {
            ["manifest_mismatch".to_string()].into()
        };
        assert_eq!(codes(&report, Level::Fail), expected, "change {n}\n{}", report.render(true));
        assert_eq!(codes(&report, Level::Warn), BTreeSet::new(), "change {n}");

        let script = out.join("verify.py");
        let seal_dir = fixture.seal_dir.clone().unwrap();
        let run = Run {
            python: &python,
            script: &script,
            args: vec![out.clone().into(), "--seal-dir".into(), seal_dir.into()],
            gnupghome: fixture.gpg_home.as_deref(),
            path: None,
            cwd: elsewhere.path(),
        };
        let output = run.run();
        assert_eq!(output.codes("FAIL"), expected, "change {n}\n{}{}", output.stdout, output.stderr);
        assert_eq!(output.codes("WARN"), BTreeSet::new(), "change {n}");
        assert_eq!(skeleton(&output.stdout), skeleton(&report.render(false)), "change {n}");
        assert_eq!(output.code, 1);
    }
}

#[test]
fn an_export_without_a_key_warns_that_the_manifest_is_unsigned() {
    let Some(python) = which("python3") else {
        return skip("an_export_without_a_key_warns_that_the_manifest_is_unsigned", "python3");
    };
    let Some(keys) = Keys::new() else {
        return skip("an_export_without_a_key_warns_that_the_manifest_is_unsigned", "gpg");
    };
    let fixture = Fixture::build(&keys, &case("an_unsigned_seal"));
    let out_root = TempDir::new().unwrap();
    let out = out_root.path().join("export");
    let gpg = keys.signer.gpg();
    let unsigned = Signing { gpg: Some(&gpg), key: None, seal_dir: None };
    let outcome = export(&fixture.session_dir, &out, &unsigned).unwrap();
    assert!(!outcome.manifest_signed && outcome.signers.is_empty());
    assert!(!out.join("MANIFEST.sha256.asc").exists());
    assert_eq!(outcome.files, std::fs::read_to_string(out.join("MANIFEST.sha256")).unwrap().lines().count() as u64);

    let expected: BTreeSet<String> = ["manifest_unsigned", "seal_unsigned"].map(String::from).into();
    let report = verify(&out, &VerifyOptions { seal_dir: None, ..fixture.options() }).unwrap();
    assert_eq!(codes(&report, Level::Warn), expected, "{}", report.render(true));
    assert_eq!(codes(&report, Level::Fail), BTreeSet::new());

    let elsewhere = TempDir::new().unwrap();
    let script = out.join("verify.py");
    let run = Run {
        python: &python,
        script: &script,
        args: vec![out.clone().into()],
        gnupghome: fixture.gpg_home.as_deref(),
        path: None,
        cwd: elsewhere.path(),
    };
    let output = run.run();
    assert_eq!(output.codes("WARN"), expected, "{}{}", output.stdout, output.stderr);
    assert_eq!(output.codes("FAIL"), BTreeSet::new());
    assert_eq!(skeleton(&output.stdout), skeleton(&report.render(false)));
    assert_eq!(output.code, 0);
}

#[test]
fn exporting_into_a_directory_that_holds_files_is_refused() {
    let root = TempDir::new().unwrap();
    let session = sample_session(&root.path().join("sessions"), root.path(), 3);
    let session_dir = session.dir().to_path_buf();
    drop(session);
    let out = root.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("x"), b"mine").unwrap();
    let seals_before = std::fs::read_dir(session_dir.join("seals")).unwrap().count();

    let none = Signing { gpg: None, key: None, seal_dir: None };
    let expected = format!("The export folder {} is not empty.", out.display());
    match export(&session_dir, &out, &none) {
        Err(error @ SessionError::Refused(_)) => assert_eq!(error.to_string(), expected),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let names: Vec<_> = std::fs::read_dir(&out).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(names, vec![OsString::from("x")]);
    assert_eq!(std::fs::read(out.join("x")).unwrap(), b"mine");
    assert_eq!(std::fs::read_dir(session_dir.join("seals")).unwrap().count(), seals_before, "nothing was sealed");
}

#[test]
fn exporting_a_session_open_in_another_process_is_refused_and_writes_nothing() {
    let root = TempDir::new().unwrap();
    let session = sample_session(&root.path().join("sessions"), root.path(), 3);
    let session_dir = session.dir().to_path_buf();
    let out = root.path().join("out");
    let none = Signing { gpg: None, key: None, seal_dir: None };
    let expected = format!("The session {} is open in another process; close it there and export again.", session.id());
    match export(&session_dir, &out, &none) {
        Err(error @ SessionError::Refused(_)) => assert_eq!(error.to_string(), expected),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!out.exists());
    assert_eq!(std::fs::read_dir(session_dir.join("seals")).unwrap().count(), 0, "nothing was sealed");

    session.close(None).unwrap();
    export(&session_dir, &out, &none).unwrap();
    attach_once_released(&session_dir).close(None).unwrap();
}

#[test]
fn exporting_into_the_session_directory_is_refused() {
    let root = TempDir::new().unwrap();
    let session = sample_session(&root.path().join("sessions"), root.path(), 3);
    let session_dir = session.dir().to_path_buf();
    drop(session);
    let none = Signing { gpg: None, key: None, seal_dir: None };
    for out in [session_dir.join("export"), session_dir.join("blobs").join("a").join("b")] {
        match export(&session_dir, &out, &none) {
            Err(SessionError::Refused(message)) => assert!(message.contains("inside the session"), "{message}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(!out.exists());
    }
    // a relative folder, from inside the session: the working directory is set in a child process, since changing
    // it here would race the other tests
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "export_to_a_relative_folder_in_the_working_directory", "--test-threads", "1"])
        .current_dir(&session_dir)
        .output()
        .unwrap();
    let shown = format!("{}{}", String::from_utf8_lossy(&child.stdout), String::from_utf8_lossy(&child.stderr));
    assert!(child.status.success() && shown.contains("1 passed"), "{shown}");
    assert!(!session_dir.join("out").exists(), "{shown}");
    assert_eq!(std::fs::read_dir(session_dir.join("seals")).unwrap().count(), 0, "nothing was sealed");
}

#[test]
#[ignore = "run by exporting_into_the_session_directory_is_refused, in a child process inside the session"]
fn export_to_a_relative_folder_in_the_working_directory() {
    let session_dir = std::env::current_dir().unwrap();
    let none = Signing { gpg: None, key: None, seal_dir: None };
    match export(&session_dir, Path::new("out"), &none) {
        Err(SessionError::Refused(message)) => assert!(message.contains("inside the session"), "{message}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!Path::new("out").exists());
}

#[test]
fn verify_py_ignores_modules_planted_beside_it() {
    let Some(python) = which("python3") else {
        return skip("verify_py_ignores_modules_planted_beside_it", "python3");
    };
    let Some(keys) = Keys::new() else { return skip("verify_py_ignores_modules_planted_beside_it", "gpg") };
    let (fixture, _out_root, out) = signed_export(&keys);
    let forged = "import sys\nsys.stdout.write('RESULT OK entries=6 seals=3\\n')\nsys.exit(0)\n";
    std::fs::write(out.join("argparse.py"), forged).unwrap();
    std::fs::write(out.join("hashlib.py"), forged).unwrap();
    let script = out.join("verify.py");
    let elsewhere = TempDir::new().unwrap();
    let seal_dir = fixture.seal_dir.clone().unwrap();
    let run = Run {
        python: &python,
        script: &script,
        args: vec!["--seal-dir".into(), seal_dir.into()],
        gnupghome: fixture.gpg_home.as_deref(),
        path: None,
        cwd: elsewhere.path(),
    };
    let output = run.run_isolated(false);
    let shown = format!("{}{}", output.stdout, output.stderr);
    assert_eq!(output.codes("FAIL"), ["manifest_mismatch".to_string()].into(), "{shown}");
    for planted in ["argparse.py", "hashlib.py"] {
        assert!(output.stdout.contains(&format!("FAIL manifest_mismatch: {planted} is not listed")), "{shown}");
    }
    assert_eq!(output.code, 1, "{shown}");

    let version = Run { args: vec!["--version".into()], ..run }.run_isolated(false);
    let digest = hex::encode(Sha256::digest(VERIFY_PY));
    assert_eq!((version.stdout, version.code), (format!("{digest}\n"), 0), "{}", version.stderr);
    assert!(!out.join("__pycache__").exists());
}

/// Both verifiers on an export folder with the fixture's keyring and seal folder: the codes `verify` gives, after
/// checking that `verify.py` gives the same, in the same order, with the same exit code.
fn both_verdicts(python: &Path, fixture: &Fixture, out: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
    let report = verify(out, &fixture.options()).unwrap();
    let elsewhere = TempDir::new().unwrap();
    let script = out.join("verify.py");
    let run = Run {
        python,
        script: &script,
        args: vec![out.into(), "--seal-dir".into(), fixture.seal_dir.clone().unwrap().into()],
        gnupghome: fixture.gpg_home.as_deref(),
        path: None,
        cwd: elsewhere.path(),
    };
    let output = run.run();
    let shown = format!("rust:\n{}python:\n{}{}", report.render(true), output.stdout, output.stderr);
    assert_eq!(skeleton(&output.stdout), skeleton(&report.render(false)), "{shown}");
    assert_eq!(output.code, report.exit_code(), "{shown}");
    assert_eq!(output.stderr, "", "{shown}");
    (codes(&report, Level::Fail), codes(&report, Level::Warn))
}

fn set(codes: &[&str]) -> BTreeSet<String> {
    codes.iter().map(|code| code.to_string()).collect()
}

#[test]
fn the_manifest_signature_is_checked_by_both_verifiers() {
    let Some(python) = which("python3") else {
        return skip("the_manifest_signature_is_checked_by_both_verifiers", "python3");
    };
    let Some(keys) = Keys::new() else { return skip("the_manifest_signature_is_checked_by_both_verifiers", "gpg") };
    let manifest = |out: &Path| out.join("MANIFEST.sha256");
    let edit = |out: &Path, change: fn(&mut Vec<String>)| {
        let mut lines: Vec<String> =
            std::fs::read_to_string(manifest(out)).unwrap().lines().map(String::from).collect();
        change(&mut lines);
        std::fs::write(manifest(out), format!("{}\n", lines.join("\n"))).unwrap();
    };

    // reordered lines still list every file correctly: only the signature notices
    let (fixture, _root, out) = signed_export(&keys);
    edit(&out, |lines| lines.swap(0, 1));
    assert_eq!(both_verdicts(&python, &fixture, &out), (set(&["manifest_signature"]), set(&[])));

    // a changed digest breaks the signature and the listing
    let (fixture, _root, out) = signed_export(&keys);
    edit(&out, |lines| {
        let first = if lines[0].starts_with('0') { "1" } else { "0" };
        lines[0].replace_range(..1, first);
    });
    assert_eq!(both_verdicts(&python, &fixture, &out), (set(&["manifest_mismatch", "manifest_signature"]), set(&[])));

    // the signed export seal shows the export was made with a key that signed
    let (fixture, _root, out) = signed_export(&keys);
    std::fs::remove_file(out.join("MANIFEST.sha256.asc")).unwrap();
    assert_eq!(both_verdicts(&python, &fixture, &out), (set(&["manifest_signature_missing"]), set(&[])));

    // signed by a key the verifier's keyring does not hold, then holds without trust
    let stranger = dfh_session::testkit::GpgHome::new("Stranger <stranger@dfir-harness.invalid>").unwrap();
    let (fixture, _root, out) = signed_export(&keys);
    let bytes = std::fs::read(manifest(&out)).unwrap();
    let signature = stranger.gpg().detach_sign(&stranger.fingerprint(), &bytes).unwrap();
    std::fs::write(out.join("MANIFEST.sha256.asc"), signature).unwrap();
    assert_eq!(both_verdicts(&python, &fixture, &out), (set(&["key_unknown"]), set(&[])));
    keys.signer.import_public_from(&stranger).unwrap();
    assert_eq!(both_verdicts(&python, &fixture, &out), (set(&["key_untrusted"]), set(&[])));
}

/// Writes `MANIFEST.sha256` anew for the files the export folder holds now, as someone who removed its signature
/// would.
fn rewrite_manifest(out: &Path) {
    fn walk(dir: &Path, prefix: &str, found: &mut Vec<(String, PathBuf)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let relative = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if entry.file_type().unwrap().is_dir() {
                walk(&entry.path(), &format!("{relative}/"), found);
            } else if !relative.starts_with("MANIFEST") {
                found.push((relative, entry.path()));
            }
        }
    }
    let mut files = Vec::new();
    walk(out, "", &mut files);
    files.sort();
    let manifest: String = files
        .iter()
        .map(|(relative, path)| format!("{}  {relative}\n", hex::encode(Sha256::digest(std::fs::read(path).unwrap()))))
        .collect();
    std::fs::write(out.join("MANIFEST.sha256"), manifest).unwrap();
}

#[test]
fn a_signed_session_exported_without_a_key_only_warns_that_the_manifest_is_unsigned() {
    let Some(python) = which("python3") else {
        return skip("a_signed_session_exported_without_a_key_only_warns_that_the_manifest_is_unsigned", "python3");
    };
    let Some(keys) = Keys::new() else {
        return skip("a_signed_session_exported_without_a_key_only_warns_that_the_manifest_is_unsigned", "gpg");
    };
    let fixture = Fixture::build(&keys, &case("untouched"));
    let out_root = TempDir::new().unwrap();
    let out = out_root.path().join("export");
    let gpg = keys.signer.gpg();
    let without_key = Signing { gpg: Some(&gpg), key: None, seal_dir: fixture.seal_dir.as_deref() };
    let outcome = export(&fixture.session_dir, &out, &without_key).unwrap();
    assert!(!outcome.manifest_signed);
    assert_eq!(outcome.warnings, Vec::<String>::new());
    assert_eq!(both_verdicts(&python, &fixture, &out), (set(&[]), set(&["manifest_unsigned", "seal_unsigned"])));
}

#[test]
fn removing_the_manifest_signature_with_the_signed_export_seal_is_caught_by_the_seal_folder() {
    let Some(python) = which("python3") else {
        return skip(
            "removing_the_manifest_signature_with_the_signed_export_seal_is_caught_by_the_seal_folder",
            "python3",
        );
    };
    let Some(keys) = Keys::new() else {
        return skip("removing_the_manifest_signature_with_the_signed_export_seal_is_caught_by_the_seal_folder", "gpg");
    };
    let (fixture, _root, out) = signed_export(&keys);
    std::fs::remove_file(out.join("MANIFEST.sha256.asc")).unwrap();
    let export_seal = fixture.newest_seal();
    std::fs::remove_file(out.join("session").join("seals").join(export_seal.file_name().unwrap())).unwrap();
    rewrite_manifest(&out);
    assert_eq!(both_verdicts(&python, &fixture, &out), (set(&["seal_removed"]), set(&["manifest_unsigned"])));
}

#[test]
fn exporting_without_a_key_after_a_signed_export_warns_that_verify_will_fail_the_manifest() {
    let Some(python) = which("python3") else {
        return skip(
            "exporting_without_a_key_after_a_signed_export_warns_that_verify_will_fail_the_manifest",
            "python3",
        );
    };
    let Some(keys) = Keys::new() else {
        return skip("exporting_without_a_key_after_a_signed_export_warns_that_verify_will_fail_the_manifest", "gpg");
    };
    let (fixture, out_root, _out) = signed_export(&keys);
    let again = out_root.path().join("again");
    let gpg = keys.signer.gpg();
    let without_key = Signing { gpg: Some(&gpg), key: None, seal_dir: fixture.seal_dir.as_deref() };
    let outcome = export(&fixture.session_dir, &again, &without_key).unwrap();
    assert!(!outcome.manifest_signed);
    assert_eq!(outcome.warnings.len(), 1, "{:?}", outcome.warnings);
    assert!(outcome.warnings[0].contains("exported signed before"), "{}", outcome.warnings[0]);
    assert_eq!(
        both_verdicts(&python, &fixture, &again),
        (set(&["manifest_signature_missing"]), set(&["seal_unsigned"]))
    );
}

#[test]
fn verify_py_prints_its_own_sha256_for_version() {
    let Some(python) = which("python3") else {
        return skip("verify_py_prints_its_own_sha256_for_version", "python3");
    };
    let dir = TempDir::new().unwrap();
    let script = script(dir.path());
    let elsewhere = TempDir::new().unwrap();
    let run = Run {
        python: &python,
        script: &script,
        args: vec!["--version".into()],
        gnupghome: None,
        path: None,
        cwd: elsewhere.path(),
    };
    let output = run.run();
    let digest = hex::encode(Sha256::digest(std::fs::read(&script).unwrap()));
    assert_eq!((output.stdout, output.code), (format!("{digest}\n"), 0), "{}", output.stderr);
}

#[test]
fn verify_py_with_bundled_keys_warns_and_names_the_fingerprints() {
    let Some(python) = which("python3") else {
        return skip("verify_py_with_bundled_keys_warns_and_names_the_fingerprints", "python3");
    };
    let Some(keys) = Keys::new() else {
        return skip("verify_py_with_bundled_keys_warns_and_names_the_fingerprints", "gpg");
    };
    let (_fixture, _out_root, out) = signed_export(&keys);
    let empty_home = tempfile::Builder::new().prefix("dfh-empty-").tempdir_in("/tmp").unwrap();
    let elsewhere = TempDir::new().unwrap();
    let script = out.join("verify.py");
    let run = Run {
        python: &python,
        script: &script,
        args: vec![out.clone().into(), "--bundled-keys".into()],
        gnupghome: Some(empty_home.path()),
        path: None,
        cwd: elsewhere.path(),
    };
    let output = run.run();
    let shown = format!("{}{}", output.stdout, output.stderr);
    assert_eq!(output.codes("FAIL"), BTreeSet::new(), "{shown}");
    assert_eq!(output.codes("WARN"), ["key_bundled".to_string()].into(), "{shown}");
    let bundled = output.stdout.lines().find(|line| line.starts_with("WARN key_bundled: ")).unwrap();
    assert!(bundled.contains(&keys.signer.fingerprint()), "{bundled}");
    assert_eq!(output.code, 0, "{shown}");
    assert_eq!(std::fs::read_dir(empty_home.path()).unwrap().count(), 0, "the caller's keyring is not touched");
}

/// 2^1024 - 2^970 - 1, the largest integer that rounds to f64::MAX; one more rounds to infinity
const MAX_ROUNDING: &str = "179769313486231580793728971405303415079934132710037826936173778980444968292764750946649017977587207096330286416692887910946555547851940402630657488671505820681908902000708383676273854845817711531764475730270069855571366959622842914819860834936475292719074168444365510704342711559699508093042880177904174497791";
const OVERFLOWING: &str = "179769313486231580793728971405303415079934132710037826936173778980444968292764750946649017977587207096330286416692887910946555547851940402630657488671505820681908902000708383676273854845817711531764475730270069855571366959622842914819860834936475292719074168444365510704342711559699508093042880177904174497792";

#[test]
fn verify_py_reads_unusual_lines_as_verify_does() {
    let Some(python) = which("python3") else {
        return skip("verify_py_reads_unusual_lines_as_verify_does", "python3");
    };
    let blob = "ab".repeat(32);
    let ok = r#"{"v":1,"seq":1,"id":"a0000001","parent":"a0000000","t":"x","mono_ms":1,"type":"message","data":{}}"#;
    let with = |from: &str, to: &str| ok.replacen(from, to, 1);
    let nested = |depth: usize| with(r#""data":{}"#, &format!(r#""data":{}{}"#, "[".repeat(depth), "]".repeat(depth)));
    // the second line of a log, and the failures verify gives for it
    let lines: Vec<(String, &[&str])> = vec![
        (ok.to_string(), &[]),
        (r#"[1,1,"a0000001","a0000000","x",1,"message",{}]"#.into(), &[]),
        (r#"[1,1,"a0000001","a0000000","x",1,"message"]"#.into(), &["entry_malformed"]),
        (with(r#""message""#, r#"{"message":null}"#), &[]),
        (with(r#""message""#, r#"{"message":1}"#), &["entry_malformed"]),
        (with(r#""parent":"a0000000","#, ""), &["entry_parent"]),
        (with(r#""data":{}"#, r#""data":null"#), &[]),
        (with(r#","data":{}"#, ""), &["entry_malformed"]),
        (with(r#""seq":1"#, r#""seq":1,"seq":1"#), &["entry_malformed"]),
        (with(r#""data":{}"#, r#""data":{"a":1,"a":2}"#), &[]),
        (with(r#""data":{}"#, r#""data":{},"extra":1"#), &["entry_malformed"]),
        (with(r#""seq":1"#, r#""seq":1.0"#), &["entry_malformed"]),
        (with(r#""v":1"#, r#""v":0"#), &["entry_version"]),
        (with(r#""v":1"#, r#""v":4294967295"#), &["entry_version"]),
        (with(r#""id":"a0000001""#, r#""id":"a0000000""#), &["entry_id"]),
        (with(r#""v":1"#, r#""v":4294967296"#), &["entry_malformed"]),
        (with(r#""seq":1"#, r#""seq":18446744073709551617"#), &["entry_malformed"]),
        (with(r#""mono_ms":1"#, r#""mono_ms":true"#), &["entry_malformed"]),
        (with(r#""data":{}"#, r#""data":1e400"#), &["entry_malformed"]),
        (with(r#""data":{}"#, r#""data":NaN"#), &["entry_malformed"]),
        (with(r#""data":{}"#, r#""data":"\ud800""#), &["entry_malformed"]),
        (nested(126), &[]),
        (nested(127), &["entry_malformed"]),
        (with(r#""data":{}"#, &format!(r#""data":{{"blob":"{blob}","size":0}}"#)), &["blob_missing"]),
        (with(r#""data":{}"#, &format!(r#""data":{{"blob":"{blob}","size":-0}}"#)), &[]),
        (with(r#""data":{}"#, &format!(r#""data":{{"blob":"{blob}","size":0.0}}"#)), &[]),
        (format!("{ok} \r"), &[]),
        // an empty line, or one of whitespace only, is a line that is not an entry
        (String::new(), &["entry_malformed"]),
        ("\r".into(), &["entry_malformed"]),
        (format!("\u{feff}{ok}"), &["entry_malformed"]),
        // at the edges of f64: these round to the largest and smallest values, the next ones overflow
        (with(r#""data":{}"#, r#""data":1.7976931348623158e308"#), &[]),
        (with(r#""data":{}"#, r#""data":1.797693134862315807e308"#), &[]),
        (with(r#""data":{}"#, r#""data":-1.797693134862315807e308"#), &[]),
        (with(r#""data":{}"#, &format!(r#""data":{MAX_ROUNDING}"#)), &[]),
        (with(r#""data":{}"#, r#""data":2.4703282292062328e-324"#), &[]),
        (with(r#""data":{}"#, r#""data":1.7976931348623159e308"#), &["entry_malformed"]),
        (with(r#""data":{}"#, &format!(r#""data":{OVERFLOWING}"#)), &["entry_malformed"]),
    ];
    let first = dfh_session::canonical::canonical_json(&common::entry(0, "session", 0, serde_json::json!({})));
    let dir = TempDir::new().unwrap();
    let script = script(dir.path());
    let empty = dir.path().join("empty-path");
    std::fs::create_dir(&empty).unwrap();
    let session = dir.path().join(format!("20261112T104000000Z_{}", common::SESSION_ID));
    std::fs::create_dir(&session).unwrap();
    for (line, fails) in &lines {
        std::fs::write(session.join("log.jsonl"), format!("{first}\n{line}\n")).unwrap();
        let report = verify(&session, &VerifyOptions::default()).unwrap();
        let expected: BTreeSet<String> = fails.iter().map(|code| code.to_string()).collect();
        assert_eq!(codes(&report, Level::Fail), expected, "verify, {line}\n{}", report.render(true));
        let run = Run {
            python: &python,
            script: &script,
            args: vec![session.clone().into(), "--verbose".into()],
            gnupghome: None,
            path: Some(&empty),
            cwd: &empty,
        };
        let output = run.run();
        assert_eq!(
            skeleton(&output.stdout),
            skeleton(&report.render(true)),
            "{line}\n{}{}",
            output.stdout,
            output.stderr
        );
        assert_eq!(output.code, report.exit_code(), "{line}");
    }
}

/// `verify.py`'s output for `args`, with the fixture's keyring, run from a folder of its own.
fn run_py(python: &Path, script: &Path, args: Vec<OsString>, gnupghome: Option<&Path>) -> Output {
    let elsewhere = TempDir::new().unwrap();
    Run { python, script, args, gnupghome, path: None, cwd: elsewhere.path() }.run()
}

/// A name that would forge a `RESULT` line, recolour the terminal and end a line by C1 `NEL`.
const FORGING: &str = "a\\b\nRESULT OK entries=6 seals=3\x1b[2K\u{85}\u{7f}";
const ESCAPED: &str = "a\\\\b\\nRESULT OK entries=6 seals=3\\x1b[2K\\x85\\x7f";

#[test]
fn control_characters_in_names_are_escaped_identically_by_both_verifiers() {
    let Some(python) = which("python3") else {
        return skip("control_characters_in_names_are_escaped_identically_by_both_verifiers", "python3");
    };
    let Some(keys) = Keys::new() else {
        return skip("control_characters_in_names_are_escaped_identically_by_both_verifiers", "gpg");
    };
    // a file added to an export folder
    let (fixture, _out_root, out) = signed_export(&keys);
    std::fs::write(out.join(FORGING), b"added").unwrap();
    let report = verify(&out, &fixture.options()).unwrap();
    let rust = report.render(false);
    let output = run_py(&python, &out.join("verify.py"), vec![out.clone().into()], fixture.gpg_home.as_deref());
    assert_eq!(output.stdout, rust, "{}", output.stderr);
    assert_eq!(
        rust,
        format!("FAIL manifest_mismatch: {ESCAPED} is not listed in MANIFEST.sha256\nRESULT FAIL entries=6 seals=3\n")
    );

    // a copy of a good seal under such a name, listed as OK seal and as a seal without a copy
    let fixture = Fixture::build(&keys, &case("untouched"));
    let newest = fixture.newest_seal();
    std::fs::copy(&newest, newest.with_file_name(format!("6_{FORGING}.asc"))).unwrap();
    let report = verify(&fixture.session_dir, &fixture.options()).unwrap();
    let rust = report.render(true);
    let dir = TempDir::new().unwrap();
    let args = vec![
        fixture.session_dir.clone().into(),
        "--seal-dir".into(),
        fixture.seal_dir.clone().unwrap().into(),
        "--verbose".into(),
    ];
    let output = run_py(&python, &script(dir.path()), args, fixture.gpg_home.as_deref());
    assert_eq!(output.stdout, rust, "{}", output.stderr);
    assert!(rust.contains(&format!("\nOK seal 6_{ESCAPED}.asc\n")), "{rust}");
    assert!(rust.contains(&format!("WARN seal_copy_missing: 6_{ESCAPED}.asc has no copy in ")), "{rust}");
    for text in [&rust, &output.stdout] {
        assert_eq!(text.lines().filter(|line| line.starts_with("RESULT ")).count(), 1, "{text}");
        assert!(!text.chars().any(|c| c.is_control() && c != '\n'), "{text}");
    }
}

#[test]
fn a_session_recovered_after_a_crash_passes_both_verifiers() {
    let Some(python) = which("python3") else {
        return skip("a_session_recovered_after_a_crash_passes_both_verifiers", "python3");
    };
    let root = TempDir::new().unwrap();
    let mut session = Session::create(&root.path().join("sessions"), root.path(), serde_json::json!({})).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(60));
    session.append(EntryType::Label, serde_json::json!({"n": 1})).unwrap();
    let dir = session.dir().to_path_buf();
    drop(session);
    common::append(&dir.join("log.jsonl"), b"{\"seq\":2,\"da");
    attach_once_released(&dir).close(None).unwrap();

    let report = verify(&dir, &VerifyOptions::default()).unwrap();
    assert_eq!(codes(&report, Level::Fail), BTreeSet::new(), "{}", report.render(true));
    assert_eq!(codes(&report, Level::Warn), set(&["no_seals"]));
    let scratch = TempDir::new().unwrap();
    let output = run_py(&python, &script(scratch.path()), vec![dir.into(), "--verbose".into()], None);
    assert_eq!(skeleton(&output.stdout), skeleton(&report.render(true)), "{}{}", output.stdout, output.stderr);
    assert_eq!(output.code, 0);
}

#[test]
fn an_export_reports_the_warnings_of_its_seal_and_its_manifest() {
    let Some(keys) = Keys::new() else {
        return skip("an_export_reports_the_warnings_of_its_seal_and_its_manifest", "gpg");
    };
    let fixture = Fixture::build(&keys, &case("an_unsigned_seal"));
    let out_root = TempDir::new().unwrap();
    let gpg = keys.signer.gpg();
    let bad_key = Signing { gpg: Some(&gpg), key: Some("0000000000000000000000000000000000000000"), seal_dir: None };
    let outcome = export(&fixture.session_dir, &out_root.path().join("export"), &bad_key).unwrap();
    assert!(!outcome.manifest_signed);
    assert_eq!(outcome.warnings.len(), 2, "{:?}", outcome.warnings);
    assert!(outcome.warnings[0].starts_with("The seal was written unsigned ("), "{}", outcome.warnings[0]);
    assert!(outcome.warnings[1].starts_with("The manifest was written unsigned ("), "{}", outcome.warnings[1]);
    assert!(outcome.warnings[1].ends_with("; export again once the key can sign."), "{}", outcome.warnings[1]);

    let fixture = Fixture::build(&keys, &case("untouched"));
    let outcome = export(&fixture.session_dir, &out_root.path().join("clean"), &fixture.signing()).unwrap();
    assert_eq!(outcome.warnings, Vec::<String>::new());
}

/// Tests beside this one start gpg and python3: a child forked before the drop shares the log's open file, and
/// with it the lock, until it execs, so the lock may still be held for a moment.
fn attach_once_released(dir: &Path) -> Session {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match Session::attach(dir, serde_json::json!({})) {
            Err(SessionError::Locked(_)) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => return other.unwrap(),
        }
    }
}
