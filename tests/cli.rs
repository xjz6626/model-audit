use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

fn cli(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_model-audit"));
    cmd.current_dir(root).env_remove("MODEL_AUDIT_API_KEY");
    cmd
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn default_files_report_and_pruning() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let data = root.join("data");
    run(cli(root).arg("prune"));
    assert_eq!(
        fs::read_to_string(data.join("config.json")).unwrap(),
        include_str!("../config.example.json")
    );
    let rows =
        "{\"ts\":\"2000-01-01T00:00:00.000Z\"}\r\ninvalid\n{\"ts\":\"2099-02-01T00:00:00Z\"}\n";
    for name in ["audit.jsonl", "verify.jsonl", "alerts.jsonl"] {
        fs::write(data.join(name), rows).unwrap();
    }
    fs::create_dir(data.join("fpd-runs")).unwrap();
    let file = fs::File::create(data.join("fpd-runs/old.json")).unwrap();
    file.set_modified(std::time::UNIX_EPOCH).unwrap();
    let stats = run(cli(root).args(["prune", "0"]));
    for key in [
        "retentionDays",
        "auditRemoved",
        "verifyRemoved",
        "alertsRemoved",
        "fpdFilesRemoved",
    ] {
        assert!(stats.contains(&format!("\"{key}\":1")));
    }
    let kept = fs::read_to_string(data.join("audit.jsonl")).unwrap();
    assert_eq!(kept, "invalid\n{\"ts\":\"2099-02-01T00:00:00Z\"}\n");
    assert!(
        !cli(root)
            .args(["verify", "cc", "--count", "4"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[cfg(unix)]
fn setup(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let bun = root.join("fixture");
    let fpd = root.join("fpd");
    fs::create_dir_all(fpd.join("bin")).unwrap();
    fs::write(fpd.join("bin/fpd.js"), "old").unwrap();
    fs::create_dir(root.join("data")).unwrap();
    fs::write(
        root.join("data/config.json"),
        json!({"lmDetectorDir":fpd,"bunPath":bun,"listenPort":0,
        "upstream":"http://127.0.0.1:3000/"})
        .to_string(),
    )
    .unwrap();
    fs::write(&bun,r#"#!/bin/sh
set -eu
case "$1" in
  add) mkdir -p node_modules/lmfpd/bin
       echo updated > node_modules/lmfpd/bin/fpd.js
       exit 0 ;;
  install) exit "${INSTALL_CODE:-0}" ;;
esac
[ "$1" = run ] && [ -f "$2" ] && [ "$3" = --json ] && [ "$4" = --no-update-check ] || exit 5
[ "$API_KEY" = "$EXPECTED" ] && [ "$FPD_NO_UPDATE_CHECK" = 1 ] || exit 6
case "$6" in
  message) [ "$BASE_URL" = http://127.0.0.1:3000 ]
    printf '{"rounds":[{"samples":[{"responseModel":"%s"},{"responseModel":"%s"}],"analysis":{"results":[{"model":"claude-sonnet-4","score":0.23456}],"probability":0.6}}],"tokenizer":{"verdict":{"class":"fixture","match":false,"status":"done"}},"echo":"%s"}' "$MODEL" "$MODEL" "$API_KEY" ;;
  responses) [ "$BASE_URL" = http://127.0.0.1:3000/v1/responses ]
    echo '{"analysis":{"prediction":"gpt-5","probability":0.59}}' ;;
  chatcompletion) [ "$BASE_URL" = http://127.0.0.1:3000/v1 ]
    echo "failure: $API_KEY" >&2
    exit 8 ;;
esac
"#).unwrap();
    fs::set_permissions(&bun, fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(unix)]
fn rows(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[cfg(unix)]
#[test]
fn verify_fixtures_env_precedence_redaction_and_alert() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    setup(root);
    let from_file = format!("file-{}", root.display());
    let from_env = format!("env-{}", root.display());
    fs::write(
        root.join(".env"),
        format!("# comment\nMODEL_AUDIT_API_KEY='{from_file}'\r\n"),
    )
    .unwrap();
    run(cli(root)
        .args([
            "verify",
            "cc",
            "--model",
            " Claude-Opus[1M] ",
            "--count",
            "1",
            "--tokenizer",
        ])
        .env("EXPECTED", &from_file));
    run(cli(root)
        .args(["verify", "all", "--count", "2", "--trigger", "auto-anomaly"])
        .env("MODEL_AUDIT_API_KEY", &from_env)
        .env("EXPECTED", &from_env));
    run(cli(root)
        .args(["verify", "grok"])
        .env("EXPECTED", &from_file));
    let records = rows(&root.join("data/verify.jsonl"));
    assert_eq!(records.len(), 4);
    let first = &records[0];
    assert_eq!(first["requestedModel"], "claude-opus");
    assert_eq!(first["responseModels"], json!(["claude-opus"]));
    assert_eq!(
        first["topCandidates"][0],
        json!({"model":"claude-sonnet-4","score":0.2346,"rank":1})
    );
    assert_eq!(first["tokenizerUsed"], true);
    assert_eq!(
        first["tokenizerVerdict"],
        json!({"tokenizerClass":"fixture","matchesModel":false,"summary":"done"})
    );
    assert!(first.get("error").is_none());
    assert_eq!(records[1]["trigger"], "auto-anomaly");
    assert_eq!(records[2]["winner"], "gpt-5");
    assert_eq!(records[2]["suspectedSwap"], false);
    assert_eq!(records[3]["exitCode"], 8);
    assert_eq!(records[3]["error"], "failure: [REDACTED]");
    let alerts = rows(&root.join("data/alerts.jsonl"));
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0]["type"], "FPD_DEGRADATION");
    for r in &records {
        let raw = fs::read_to_string(r["rawOutputFile"].as_str().unwrap()).unwrap();
        assert!(!raw.contains(&from_env) && !raw.contains(&from_file));
    }
    for cmd in ["status", "report"] {
        let report = run(cli(root).args([cmd, "10"]));
        assert!(report.contains("SUSPECT_SWAP") && report.contains("FPD_DEGRADATION"));
    }
}

#[cfg(unix)]
#[test]
fn staged_update_keeps_current_install_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    setup(root);
    let file = root.join("fpd/bin/fpd.js");
    assert!(
        !cli(root)
            .arg("update-fpd")
            .env("INSTALL_CODE", "1")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), "old");
    run(cli(root).arg("update-fpd"));
    assert_eq!(fs::read_to_string(file).unwrap(), "updated\n");
}

#[test]
fn migrate_repeat_and_export() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let legacy = root.join("v2");
    fs::create_dir(&legacy).unwrap();
    for file in ["audit", "alerts", "verify"] {
        fs::write(
            legacy.join(format!("{file}.jsonl")),
            json!({"source":"proxy","ts":"2025-10-02T12:34:56Z","kind":file}).to_string(),
        )
        .unwrap();
    }
    for n in [3, 0] {
        assert_eq!(
            run(cli(root).args(["migrate", "--from-v2", "v2"])).trim(),
            format!("Imported {n}")
        );
    }
    let lines = run(cli(root).args(["export", "--format", "jsonl"]));
    assert_eq!(lines.lines().count(), 3);
    for line in lines.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        assert_eq!(row["source"], "legacy");
        assert_eq!(row["channelSlug"], Value::Null);
    }
    assert!(run(cli(root).arg("doctor")).contains("SQLite ok"));
}

#[cfg(unix)]
#[test]
fn missing_confidence_and_tokenizer_disagreement() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    setup(root);
    for (analysis, expected) in [
        (json!({"prediction":"gpt-6-luna"}), "Inconclusive"),
        (
            json!({"prediction":"gpt-6.3-astra","probability":0.91}),
            "SuspectedSwap",
        ),
    ] {
        let output = json!({"analysis":analysis,"tokenizer":{"verdict":{"match":false}}});
        fs::write(
            root.join("fixture"),
            format!(
                "#!/bin/sh\ncase \"$*\" in *--tokenizer*) echo '{output}';; *) exit 1;; esac\n"
            ),
        )
        .unwrap();
        run(cli(root)
            .args(["verify", "codex", "--tokenizer"])
            .env("MODEL_AUDIT_API_KEY", "local-fixture"));
        let v = rows(&root.join("data/verify.jsonl")).pop().unwrap();
        assert_eq!(v["verdict"], expected);
        assert_eq!(v["suspectedSwap"], expected == "SuspectedSwap");
    }
}
