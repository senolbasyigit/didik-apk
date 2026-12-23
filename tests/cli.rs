use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_didik-apk"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data"))
        .args(args)
        .output()
        .unwrap()
}

fn text(args: &[&str]) -> String {
    let out = run(args);
    assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn summary() {
    let out = text(&["harbor.apk"]);
    for part in [
        "org.example.harbor",
        "Open to other apps: 5 of 6 components",
        "https://harbor.example.org/berth/*",
        "Signatures (found, not validated): v1, v2, v3, v4",
        "AndroidManifest.xml:0xf2c+20",
    ] {
        assert!(out.contains(part), "{part} is missing in\n{out}");
    }
    assert!(!out.contains("SyncService"));
    assert!(text(&["harbor.apk", "--all"]).contains("SyncService"));
}

#[test]
fn json_has_the_common_fields() {
    for args in [
        &["harbor.apk"][..],
        &["harbor.apk", "--manifest"],
        &["harbor.apk", "--classes"],
        &["harbor.apk", "--class", "org.example.harbor.MainActivity"],
        &["harbor.apk", "--find", "tides"],
        &["harbor.apk", "--refs", "startService"],
        &["samples-039.dex", "--classes"],
    ] {
        let args = [args, &["--json"]].concat();
        let out = text(&args);
        for key in ["\"tool\": \"didik-apk\"", "\"schema\": 1", "\"warnings\":"] {
            assert!(out.contains(key), "{key} is missing for {args:?}");
        }
    }
}

#[test]
fn exit_codes() {
    let code = |args: &[&str]| run(args).status.code();
    assert_eq!(code(&["harbor.apk", "--fail-on", "debuggable"]), Some(1));
    assert_eq!(code(&["harbor.apk", "--fail-on", "x,any"]), Some(1));
    assert_eq!(code(&["harbor.apk", "--fail-on", "unsigned"]), Some(0));
    assert_eq!(code(&["harbor.apk", "--class", "no.Such"]), Some(2));
    assert_eq!(code(&["harbor.apk", "--xml", "none.xml"]), Some(2));
    assert_eq!(code(&["missing.apk"]), Some(2));
    assert_eq!(code(&["README.md"]), Some(2));
    assert_eq!(code(&["samples-039.dex"]), Some(2));
    assert_eq!(code(&[]), Some(2));
}

#[test]
fn a_dex_file_alone_has_plain_offsets() {
    let out = text(&["samples-039.dex", "--classes"]);
    assert!(out.starts_with("0x"), "{out}");
    let out = text(&["samples-039.dex", "--class", "org.example.harbor.Samples"]);
    assert!(out.starts_with(".class"), "{out}");
}
