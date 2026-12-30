//! Native Rust implementation of `brigade run approve` (signed human-approval/v2 + SoD).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use brigade_verify_engine::sha256_hex;
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::expand_user;

use super::{ApprovalDecision, ApprovalReasonCode, ApprovalScope, RunApproveArgs};

const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const IN_TOTO_TEST_RESULT_PREDICATE_TYPE: &str = "https://in-toto.io/attestation/test-result/v0.1";
const HUMAN_APPROVAL_V2_PREDICATE_TYPE: &str = "https://brigade.dev/attestation/human-approval/v2";
const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const ATTESTATION_PROFILE: &str = "brigade.sshsig-dsse.v1";
const ATTESTATION_NAMESPACE: &str = "brigade-attestation";
const KEY_ENV: &str = "BRIGADE_ATTESTATION_KEY_FILE";
const SOD_POLICY_NAME: &str = "brigade.sod.v2";
const SOD_POLICY_TEXT: &str = "brigade.sod.v2\n\
approver.kind must be human.\n\
approver keyid must differ from every verified Test Result producer key.\n\
requester identity must be verified from the signed request evidence.\n\
approver principal and keyid must differ from the verified requester.\n\
approver keyid must differ from the workspace attestation key when present.\n\
approval journal sequence must precede every merge or ship stage event.\n\
an allow decision must be unexpired at verification time.\n";

const SSH_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct JournalEvent {
    sequence: u64,
    event_type: String,
    event_digest: String,
    payload: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestResultEvidence {
    verify_run_id: String,
    payload_sha256: String,
    envelope_sha256: String,
    profile: String,
    signer_keyid: String,
    producer_keyids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApprovalEvidence {
    baseline_commit: Option<String>,
    changes_patch_sha256: Option<String>,
    test_results: Vec<TestResultEvidence>,
}

impl ApprovalEvidence {
    fn empty() -> Self {
        Self {
            baseline_commit: None,
            changes_patch_sha256: None,
            test_results: Vec::new(),
        }
    }

    fn producer_keyids(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for item in &self.test_results {
            for k in &item.producer_keyids {
                out.insert(k.clone());
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RequesterIdentity {
    principal: String,
    keyid: String,
    baseline_commit: String,
    statement_sha256: String,
    envelope_sha256: String,
}

impl RequesterIdentity {
    fn binding(&self) -> Value {
        json!({
            "status": "verified",
            "principal": self.principal,
            "keyid": self.keyid,
            "baselineCommit": self.baseline_commit,
            "statementSha256": self.statement_sha256,
            "envelopeSha256": self.envelope_sha256,
        })
    }
}

fn decision_str(d: ApprovalDecision) -> &'static str {
    match d {
        ApprovalDecision::Allow => "allow",
        ApprovalDecision::Deny => "deny",
        ApprovalDecision::Hold => "hold",
    }
}

fn scope_str(s: ApprovalScope) -> &'static str {
    match s {
        ApprovalScope::Run => "run",
        ApprovalScope::Merge => "merge",
    }
}

fn reason_code_str(r: ApprovalReasonCode) -> &'static str {
    match r {
        ApprovalReasonCode::ReviewedDiff => "reviewed-diff",
        ApprovalReasonCode::ReviewedTests => "reviewed-tests",
        ApprovalReasonCode::PolicyException => "policy-exception",
        ApprovalReasonCode::RejectedChange => "rejected-change",
        ApprovalReasonCode::NeedsRework => "needs-rework",
        ApprovalReasonCode::Other => "other",
    }
}

fn is_valid_run_id(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex_40_or_64(s: &str) -> bool {
    is_hex_len(s, 40) || is_hex_len(s, 64)
}

fn is_valid_key_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, ':' | '+' | '/' | '=' | '.' | '_' | '-')
        })
}

fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return Err("--expires-in must look like 30m, 24h, 2d, or 90s".to_string());
    }
    let (num_part, unit) = trimmed.split_at(trimmed.len() - 1);
    if !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err("--expires-in must look like 30m, 24h, 2d, or 90s".to_string());
    }
    let count: u64 = num_part
        .parse()
        .map_err(|_| "--expires-in must look like 30m, 24h, 2d, or 90s".to_string())?;
    let mult: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err("--expires-in must look like 30m, 24h, 2d, or 90s".to_string()),
    };
    let secs = count
        .checked_mul(mult)
        .ok_or_else(|| "--expires-in must not exceed 365d".to_string())?;
    if secs > 365 * 86400 {
        return Err("--expires-in must not exceed 365d".to_string());
    }
    Ok(secs)
}

fn validate_reason(reason: &str) -> Result<String, String> {
    if reason.chars().count() > 500 {
        return Err("--reason must not exceed 500 characters".to_string());
    }
    if reason.chars().any(|c| (c as u32) < 32 && c != '\t') {
        return Err(
            "--reason must be plain text without line breaks or control characters".to_string(),
        );
    }
    for token in reason.split_whitespace() {
        let candidate = token.trim_matches(|c| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | ':' | '"' | '\''
            )
        });
        let bytes = candidate.as_bytes();
        let is_win_abs = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        if candidate.starts_with('/') || is_win_abs {
            return Err("--reason must not contain absolute paths".to_string());
        }
    }
    Ok(reason.to_string())
}

fn canonical_json_bytes(val: &Value) -> Vec<u8> {
    fn sort_value(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
                for (k, v) in map {
                    sorted.insert(k.clone(), sort_value(v));
                }
                let mut out = Map::new();
                for (k, v) in sorted {
                    out.insert(k, v);
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_vec(&sort_value(val)).unwrap_or_default()
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 byte".to_string()),
        }
    };
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let a = val(chunk[0])? as u32;
        let b = val(chunk[1])? as u32;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        let c = if c_pad { 0 } else { val(chunk[2])? as u32 };
        let d = if d_pad { 0 } else { val(chunk[3])? as u32 };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xff) as u8);
        if !c_pad {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !d_pad {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"DSSEv1 ");
    buf.extend_from_slice(payload_type.len().to_string().as_bytes());
    buf.push(b' ');
    buf.extend_from_slice(payload_type.as_bytes());
    buf.push(b' ');
    buf.extend_from_slice(payload.len().to_string().as_bytes());
    buf.push(b' ');
    buf.extend_from_slice(payload);
    buf
}

fn format_utc_micros(secs: u64, micros: u32) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

fn now_epoch_micros() -> (u64, u32) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (dur.as_secs(), dur.subsec_micros())
}

fn random_hex32() -> String {
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut bytes).is_ok() {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let (s, us) = now_epoch_micros();
    let seed = format!("{s}:{us}:{}", std::process::id());
    sha256_hex(seed.as_bytes())[..32].to_string()
}

fn run_command_bounded(
    program: &str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("{program} failed to spawn: {err}"))?;
    if let Some(input) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(input);
        }
    }
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = child
                    .wait_with_output()
                    .map_err(|err| format!("{program} wait failed: {err}"))?;
                return Ok((
                    output.status.code().unwrap_or(1),
                    output.stdout,
                    output.stderr,
                ));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{program} timed out after {} seconds",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(format!("{program} wait failed: {err}")),
        }
    }
}

fn ssh_keygen_fingerprint(key_or_pub: &Path) -> Result<String, String> {
    let pub_candidate = PathBuf::from(format!("{}.pub", key_or_pub.display()));
    let target = if pub_candidate.is_file() {
        pub_candidate
    } else {
        key_or_pub.to_path_buf()
    };
    let target_str = target.to_string_lossy().to_string();
    let (rc, out, err) =
        run_command_bounded("ssh-keygen", &["-lf", &target_str], None, SSH_TIMEOUT)?;
    if rc != 0 {
        return Err(format!(
            "ssh-keygen -lf failed for {}: {}",
            target.display(),
            String::from_utf8_lossy(&err).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out);
    let tokens: Vec<&str> = stdout.split_whitespace().collect();
    if tokens.len() < 2 {
        return Err(format!(
            "unexpected ssh-keygen -lf output: {}",
            stdout.trim()
        ));
    }
    Ok(tokens[1].to_string())
}

fn ssh_sign_pae(pae: &[u8], key_path: &Path) -> Result<String, String> {
    if !key_path.is_file() {
        return Err(format!("signing key not found: {}", key_path.display()));
    }
    let key_str = key_path.to_string_lossy().to_string();
    let (rc, out, err) = run_command_bounded(
        "ssh-keygen",
        &["-Y", "sign", "-f", &key_str, "-n", ATTESTATION_NAMESPACE],
        Some(pae),
        SSH_TIMEOUT,
    )?;
    if rc != 0 {
        return Err(format!(
            "ssh-keygen -Y sign failed (code {rc}): {}",
            String::from_utf8_lossy(&err).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

fn ssh_find_principals(allowed_signers: &Path, armored_sig: &str) -> Result<Vec<String>, String> {
    let tmp = std::env::temp_dir().join(format!(
        "brigade-sig-{}-{}.sig",
        std::process::id(),
        random_hex32()
    ));
    std::fs::write(&tmp, armored_sig.as_bytes())
        .map_err(|err| format!("failed to write temp sig: {err}"))?;
    let as_str = allowed_signers.to_string_lossy().to_string();
    let tmp_str = tmp.to_string_lossy().to_string();
    let res = run_command_bounded(
        "ssh-keygen",
        &["-Y", "find-principals", "-f", &as_str, "-s", &tmp_str],
        None,
        SSH_TIMEOUT,
    );
    let _ = std::fs::remove_file(&tmp);
    let (rc, out, _) = res?;
    if rc != 0 {
        return Ok(Vec::new());
    }
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

fn ssh_verify_pae(
    allowed_signers: &Path,
    principal: &str,
    pae: &[u8],
    armored_sig: &str,
) -> Result<bool, String> {
    if !allowed_signers.is_file() {
        return Ok(false);
    }
    let tmp = std::env::temp_dir().join(format!(
        "brigade-verify-{}-{}.sig",
        std::process::id(),
        random_hex32()
    ));
    std::fs::write(&tmp, armored_sig.as_bytes())
        .map_err(|err| format!("failed to write temp sig: {err}"))?;
    let as_str = allowed_signers.to_string_lossy().to_string();
    let tmp_str = tmp.to_string_lossy().to_string();
    let res = run_command_bounded(
        "ssh-keygen",
        &[
            "-Y",
            "verify",
            "-f",
            &as_str,
            "-I",
            principal,
            "-n",
            ATTESTATION_NAMESPACE,
            "-s",
            &tmp_str,
        ],
        Some(pae),
        SSH_TIMEOUT,
    );
    let _ = std::fs::remove_file(&tmp);
    let (rc, _, _) = res?;
    Ok(rc == 0)
}

fn create_dsse_envelope(statement: &Value, key_path: &Path) -> Result<Value, String> {
    let stmt_bytes = canonical_json_bytes(statement);
    let pae = dsse_pae(DSSE_PAYLOAD_TYPE, &stmt_bytes);
    let armored_sig = ssh_sign_pae(&pae, key_path)?;
    let keyid = ssh_keygen_fingerprint(key_path)?;
    Ok(json!({
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": b64_encode(&stmt_bytes),
        "signatures": [
            {
                "keyid": keyid,
                "sig": b64_encode(armored_sig.as_bytes()),
            }
        ],
        "brigade": {
            "profile": ATTESTATION_PROFILE,
            "namespace": ATTESTATION_NAMESPACE,
        }
    }))
}

fn verify_dsse_envelope(
    envelope: &Value,
    target: &Path,
    expected_principal: Option<&str>,
    expected_predicate_type: &str,
) -> Result<(String, String, Value, Vec<u8>), String> {
    if envelope.get("payloadType").and_then(Value::as_str) != Some(DSSE_PAYLOAD_TYPE) {
        return Err("invalid envelope payloadType".to_string());
    }
    let payload_b64 = envelope
        .get("payload")
        .and_then(Value::as_str)
        .ok_or_else(|| "envelope missing payload".to_string())?;
    let payload_bytes = b64_decode(payload_b64)?;
    let statement: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| "envelope payload is not valid JSON".to_string())?;
    if statement.get("predicateType").and_then(Value::as_str) != Some(expected_predicate_type) {
        return Err("envelope predicateType mismatch".to_string());
    }
    let sigs = envelope
        .get("signatures")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "envelope has no signatures".to_string())?;
    let sig_obj = sigs[0]
        .as_object()
        .ok_or_else(|| "invalid signature entry".to_string())?;
    let sig_b64 = sig_obj
        .get("sig")
        .and_then(Value::as_str)
        .ok_or_else(|| "signature missing sig".to_string())?;
    let keyid = sig_obj
        .get("keyid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let armored_bytes = b64_decode(sig_b64)?;
    let armored = String::from_utf8(armored_bytes)
        .map_err(|_| "invalid utf8 in armored signature".to_string())?;
    let allowed_signers = target
        .join(".brigade")
        .join("attestation")
        .join("allowed_signers");
    if !allowed_signers.is_file() {
        return Err("allowed_signers policy file not found".to_string());
    }
    let pae = dsse_pae(DSSE_PAYLOAD_TYPE, &payload_bytes);
    let candidates: Vec<String> = match expected_principal {
        Some(p) => vec![p.to_string()],
        None => ssh_find_principals(&allowed_signers, &armored)?,
    };
    for cand in candidates {
        if ssh_verify_pae(&allowed_signers, &cand, &pae, &armored)? {
            return Ok((cand, keyid, statement, payload_bytes));
        }
    }
    Err(
        "signing key and principal are not trusted by the target allowed_signers policy"
            .to_string(),
    )
}

fn load_json_object(path: &Path, label: &str) -> Result<Map<String, Value>, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| format!("{label} is missing or not a regular file"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("{label} is missing or not a regular file"));
    }
    let raw = std::fs::read_to_string(path).map_err(|_| format!("{label} is not readable JSON"))?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|_| format!("{label} is not readable JSON"))?;
    val.as_object()
        .cloned()
        .ok_or_else(|| format!("{label} is not readable JSON"))
}

fn read_journal(run_dir: &Path) -> Result<Vec<JournalEvent>, String> {
    let path = run_dir.join("events").join("lifecycle.jsonl");
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|_| "lifecycle journal is not readable".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("lifecycle journal is not readable".to_string());
    }
    let raw = std::fs::read_to_string(&path)
        .map_err(|_| "lifecycle journal is not readable".to_string())?;
    if !raw.is_empty() && !raw.ends_with('\n') {
        return Err("lifecycle journal is corrupt".to_string());
    }
    let mut events = Vec::new();
    let mut expected_prev: Option<String> = None;
    for (expected_seq, line) in (1u64..).zip(raw.lines()) {
        if line.trim().is_empty() {
            return Err("lifecycle journal is corrupt".to_string());
        }
        let val: Value =
            serde_json::from_str(line).map_err(|_| "lifecycle journal is corrupt".to_string())?;
        let obj = val
            .as_object()
            .ok_or_else(|| "lifecycle journal is corrupt".to_string())?;
        let seq = obj
            .get("sequence")
            .and_then(Value::as_u64)
            .ok_or_else(|| "lifecycle journal is corrupt".to_string())?;
        if seq != expected_seq {
            return Err("lifecycle journal is corrupt".to_string());
        }
        let prev = obj
            .get("previous_digest")
            .and_then(Value::as_str)
            .map(str::to_string);
        if prev != expected_prev {
            return Err("lifecycle journal is corrupt".to_string());
        }
        let event_digest = obj
            .get("event_digest")
            .and_then(Value::as_str)
            .filter(|d| is_hex_len(d, 64))
            .ok_or_else(|| "lifecycle journal is corrupt".to_string())?
            .to_string();
        // Verify event digest chain
        let mut without = obj.clone();
        without.remove("event_digest");
        without.remove("event_id");
        let computed = sha256_hex(&canonical_json_bytes(&Value::Object(without)));
        if computed != event_digest {
            return Err("lifecycle journal is corrupt".to_string());
        }
        let event_type = obj
            .get("event_type")
            .and_then(Value::as_str)
            .ok_or_else(|| "lifecycle journal is corrupt".to_string())?
            .to_string();
        let payload = obj
            .get("payload")
            .and_then(Value::as_object)
            .cloned()
            .ok_or_else(|| "lifecycle journal is corrupt".to_string())?;
        events.push(JournalEvent {
            sequence: seq,
            event_type,
            event_digest: event_digest.clone(),
            payload,
        });
        expected_prev = Some(event_digest);
    }
    Ok(events)
}

#[allow(clippy::too_many_arguments)]
fn append_journal_event(
    run_dir: &Path,
    run_id: &str,
    prev_sequence: u64,
    prev_digest: &str,
    schema_version: u64,
    event_type: &str,
    payload: Value,
    idempotency_key: &str,
    recorded_at: &str,
) -> Result<Value, String> {
    let seq = prev_sequence + 1;
    let req_obj = json!({
        "event_type": event_type,
        "idempotency_key": idempotency_key,
        "payload": payload,
    });
    let request_digest = sha256_hex(&canonical_json_bytes(&req_obj));
    let pre_digest = json!({
        "schema": "brigade.run_event.v1",
        "schema_version": schema_version,
        "run_id": run_id,
        "sequence": seq,
        "event_type": event_type,
        "recorded_at": recorded_at,
        "idempotency_key": idempotency_key,
        "request_digest": request_digest,
        "previous_digest": prev_digest,
        "payload": payload,
    });
    let event_digest = sha256_hex(&canonical_json_bytes(&pre_digest));
    let event_id = format!("{run_id}-{seq:06}-{}", &event_digest[..12]);
    let mut full = pre_digest.as_object().cloned().unwrap_or_default();
    full.insert("event_digest".to_string(), json!(event_digest));
    full.insert("event_id".to_string(), json!(event_id));
    let full_val = Value::Object(full);
    let mut line = canonical_json_bytes(&full_val);
    line.push(b'\n');

    let events_dir = run_dir.join("events");
    let deadline = Instant::now() + Duration::from_secs(5);
    #[cfg(unix)]
    let _guard = {
        let dir = crate::hooks::unix_io::AnchoredDir::ensure_chain(run_dir, &["events"], None)
            .map_err(|err| format!("failed to open lifecycle events dir: {err}"))?;
        loop {
            match dir.lock_exclusive(".lifecycle.lock") {
                Ok(file) => break file,
                Err(err) if err.contains("busy") => {
                    if Instant::now() >= deadline {
                        return Err("timed out waiting for lifecycle journal lock".to_string());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(err) => return Err(format!("failed to lock lifecycle journal: {err}")),
            }
        }
    };
    #[cfg(not(unix))]
    let _guard = {
        let lock_path = events_dir.join(".lifecycle.lock");
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(_) => break,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if Instant::now() >= deadline {
                        return Err("timed out waiting for lifecycle journal lock".to_string());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(err) => return Err(format!("failed to lock lifecycle journal: {err}")),
            }
        }
        struct LockGuard(PathBuf);
        impl Drop for LockGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        LockGuard(lock_path)
    };

    let live_events = read_journal(run_dir)?;
    let live_last = live_events
        .last()
        .ok_or_else(|| "lifecycle journal has no chain head".to_string())?;
    if live_last.sequence != prev_sequence || live_last.event_digest != prev_digest {
        return Err("lifecycle journal changed concurrently during approval; retry".to_string());
    }

    let path = events_dir.join("lifecycle.jsonl");
    let mut file = OpenOptions::new()
        .append(true)
        .open(&path)
        .map_err(|err| format!("failed to open lifecycle journal: {err}"))?;
    file.write_all(&line)
        .map_err(|err| format!("failed to append lifecycle journal: {err}"))?;
    let _ = file.sync_all();
    Ok(full_val)
}

fn collect_test_result_evidence(
    target: &Path,
    producer_run_id: &str,
    final_tree: &str,
) -> Result<ApprovalEvidence, String> {
    if !is_hex_40_or_64(final_tree) {
        return Err("run final tree fingerprint is invalid".to_string());
    }
    let root = target.join(".brigade").join("work").join("verify-runs");
    let mut results = Vec::new();
    let mut baselines = BTreeSet::new();
    let mut patch_digests = BTreeSet::new();
    let mut other_tree_found = false;

    if root.is_dir() {
        let mut children: Vec<PathBuf> = std::fs::read_dir(&root)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        children.sort();
        for child in children {
            if std::fs::symlink_metadata(&child)
                .map(|m| m.file_type().is_symlink() || !m.is_dir())
                .unwrap_or(true)
            {
                continue;
            }
            let receipt_path = child.join("receipt.json");
            if !receipt_path.is_file() {
                continue;
            }
            let receipt = load_json_object(&receipt_path, "verify receipt")?;
            if receipt.get("producer_run_id").and_then(Value::as_str) != Some(producer_run_id) {
                continue;
            }
            let verify_run_id = receipt
                .get("run_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let baseline_commit = receipt
                .get("baseline_commit")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let tree_fp = receipt
                .get("tree_fingerprint")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !is_hex_40_or_64(tree_fp) {
                return Err("matching verify receipt tree fingerprint is invalid".to_string());
            }
            if tree_fp != final_tree {
                other_tree_found = true;
                continue;
            }
            let patch_sha = receipt
                .get("changes_patch_sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let patch_path = child.join("changes.patch");
            let child_name = child.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let patch_ok = std::fs::symlink_metadata(&patch_path)
                .map(|m| !m.file_type().is_symlink() && m.is_file())
                .unwrap_or(false)
                && std::fs::read(&patch_path)
                    .map(|b| sha256_hex(&b) == patch_sha)
                    .unwrap_or(false);
            if !is_valid_run_id(&verify_run_id)
                || verify_run_id != child_name
                || !is_hex_40_or_64(&baseline_commit)
                || !is_hex_len(&patch_sha, 64)
                || !patch_ok
            {
                return Err("matching verify receipt identity or digest is invalid".to_string());
            }
            let att_path = child.join("attestation.json");
            let env_map = load_json_object(&att_path, "Test Result envelope")?;
            let env_val = Value::Object(env_map);
            let (_, signer_keyid, statement, payload_bytes) = verify_dsse_envelope(
                &env_val,
                target,
                None,
                IN_TOTO_TEST_RESULT_PREDICATE_TYPE,
            )
            .map_err(|_| {
                format!(
                    "matching verify receipt {verify_run_id} requires a re-derived SIGNED-OK PASSED Test Result"
                )
            })?;
            let pred = statement.get("predicate").and_then(Value::as_object);
            let brigade_profile = env_val
                .get("brigade")
                .and_then(|b| b.get("profile"))
                .and_then(Value::as_str);
            if !is_valid_key_id(&signer_keyid)
                || pred.and_then(|p| p.get("result")).and_then(Value::as_str) != Some("PASSED")
                || brigade_profile != Some(ATTESTATION_PROFILE)
            {
                return Err(format!(
                    "matching verify receipt {verify_run_id} requires a re-derived SIGNED-OK PASSED Test Result"
                ));
            }
            let payload_sha256 = sha256_hex(&payload_bytes);
            let envelope_sha256 = sha256_hex(&canonical_json_bytes(&env_val));
            results.push(TestResultEvidence {
                verify_run_id,
                payload_sha256,
                envelope_sha256,
                profile: ATTESTATION_PROFILE.to_string(),
                signer_keyid: signer_keyid.clone(),
                producer_keyids: vec![signer_keyid],
            });
            baselines.insert(baseline_commit);
            patch_digests.insert(patch_sha);
        }
    }

    if results.is_empty() {
        if other_tree_found {
            return Err(
                "allow requires a re-derived SIGNED-OK Test Result for the run final tree"
                    .to_string(),
            );
        }
        return Err(
            "allow requires at least one re-derived SIGNED-OK Test Result envelope".to_string(),
        );
    }
    if baselines.len() != 1 {
        return Err("matching verify receipts do not agree on baseline commit".to_string());
    }
    if patch_digests.len() != 1 {
        return Err("matching verify receipts do not agree on patch digest".to_string());
    }
    results.sort_by(|a, b| {
        a.payload_sha256
            .cmp(&b.payload_sha256)
            .then_with(|| a.verify_run_id.cmp(&b.verify_run_id))
    });
    Ok(ApprovalEvidence {
        baseline_commit: baselines.into_iter().next(),
        changes_patch_sha256: patch_digests.into_iter().next(),
        test_results: results,
    })
}

fn verify_recorded_request(
    target: &Path,
    run_dir: &Path,
    events: &[JournalEvent],
) -> Result<Option<RequesterIdentity>, String> {
    let req_events: Vec<&JournalEvent> = events
        .iter()
        .filter(|e| e.event_type == "request.signed")
        .collect();
    if req_events.is_empty() {
        return Ok(None);
    }
    if req_events.len() != 1 {
        return Err("signed request evidence is ambiguous".to_string());
    }
    let ev = req_events[0];
    let nonce = ev
        .payload
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|n| is_hex_len(n, 32))
        .ok_or_else(|| "signed request event is invalid".to_string())?;
    let rel_path = ev
        .payload
        .get("attestation_path")
        .and_then(Value::as_str)
        .ok_or_else(|| "signed request event is invalid".to_string())?;
    let expected_rel = format!("requests/{nonce}.json");
    if rel_path != expected_rel {
        return Err("signed request path is invalid".to_string());
    }
    let principal = ev
        .payload
        .get("requester_principal")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "signed request event is invalid".to_string())?
        .to_string();
    let keyid = ev
        .payload
        .get("requester_keyid")
        .and_then(Value::as_str)
        .filter(|s| is_valid_key_id(s))
        .ok_or_else(|| "signed request event is invalid".to_string())?
        .to_string();
    let baseline_commit = ev
        .payload
        .get("baseline_commit")
        .and_then(Value::as_str)
        .filter(|s| is_hex_40_or_64(s))
        .ok_or_else(|| "signed request event is invalid".to_string())?
        .to_string();
    let statement_sha256 = ev
        .payload
        .get("statement_sha256")
        .and_then(Value::as_str)
        .filter(|s| is_hex_len(s, 64))
        .ok_or_else(|| "signed request event is invalid".to_string())?
        .to_string();
    let req_path = run_dir.join(rel_path);
    let env_map = load_json_object(&req_path, "signed request")?;
    let env_val = Value::Object(env_map);
    let (_, verified_keyid, _stmt, payload_bytes) = verify_dsse_envelope(
        &env_val,
        target,
        Some(&principal),
        "https://brigade.dev/attestation/agent-request/v1",
    )
    .map_err(|_| "signed request signature failed verification".to_string())?;
    if verified_keyid != keyid || sha256_hex(&payload_bytes) != statement_sha256 {
        return Err("signed request digest or keyid mismatch".to_string());
    }
    let envelope_sha256 = sha256_hex(&canonical_json_bytes(&env_val));
    Ok(Some(RequesterIdentity {
        principal,
        keyid,
        baseline_commit,
        statement_sha256,
        envelope_sha256,
    }))
}

fn is_merge_or_ship_event(ev: &JournalEvent) -> bool {
    let et = ev.event_type.to_ascii_lowercase();
    if matches!(et.as_str(), "merge" | "ship" | "run.merge" | "run.ship")
        || et.starts_with("merge.")
        || et.starts_with("ship.")
        || et.starts_with("run.merge.")
        || et.starts_with("run.ship.")
    {
        return true;
    }
    ev.payload
        .get("stage")
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "merge" | "ship"))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_sod(
    principal: &str,
    keyid: &str,
    decision: &str,
    expires_after_now: bool,
    evidence: &ApprovalEvidence,
    requester: Option<&RequesterIdentity>,
    events: &[JournalEvent],
    approval_sequence: u64,
    workspace_keyid: Option<&str>,
) -> Value {
    let producer_keys = evidence.producer_keyids();
    let mut checks = vec![
        json!({
            "id": "approver-is-human",
            "status": "passed",
            "detail": "declared",
        }),
        json!({
            "id": "approver-not-producer",
            "status": if !producer_keys.contains(keyid) { "passed" } else { "failed" },
        }),
    ];
    match requester {
        None => checks.push(json!({
            "id": "approver-not-requester",
            "status": "indeterminate",
            "detail": "requester identity unavailable",
        })),
        Some(req) => checks.push(json!({
            "id": "approver-not-requester",
            "status": if principal != req.principal && keyid != req.keyid { "passed" } else { "failed" },
        })),
    }
    checks.push(json!({
        "id": "approver-key-not-workspace-key",
        "status": if workspace_keyid.is_none_or(|wk| wk != keyid) { "passed" } else { "failed" },
    }));
    let precedes_merge_ship = !events
        .iter()
        .any(|e| is_merge_or_ship_event(e) && e.sequence < approval_sequence);
    checks.push(json!({
        "id": "approval-before-merge-ship",
        "status": if precedes_merge_ship { "passed" } else { "failed" },
    }));
    let expired = decision == "allow" && !expires_after_now;
    checks.push(json!({
        "id": "approval-not-expired",
        "status": if expired { "failed" } else { "passed" },
    }));
    let has_failed = checks
        .iter()
        .any(|c| c.get("status").and_then(Value::as_str) == Some("failed"));
    let has_indeterminate = checks
        .iter()
        .any(|c| c.get("status").and_then(Value::as_str) == Some("indeterminate"));
    let result = if has_failed {
        "FAILED"
    } else if has_indeterminate {
        "INDETERMINATE"
    } else {
        "PASSED"
    };
    json!({
        "result": result,
        "checks": checks,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_v2_statement(
    run_id: &str,
    chain_head: &str,
    tree_fingerprint: &str,
    evidence: &ApprovalEvidence,
    requester: Option<&RequesterIdentity>,
    decision: &str,
    scope: &str,
    principal: &str,
    keyid: &str,
    decided_at: &str,
    expires_at: &str,
    nonce: &str,
    reason_code: &str,
    reason: &str,
) -> Value {
    let mut subjects = vec![json!({
        "name": "git:tree",
        "digest": {"gitTree": tree_fingerprint},
    })];
    if let Some(ref patch_sha) = evidence.changes_patch_sha256 {
        subjects.push(json!({
            "name": "changes.patch",
            "digest": {"sha256": patch_sha},
        }));
    }
    for item in &evidence.test_results {
        subjects.push(json!({
            "name": format!("test-result:{}", item.verify_run_id),
            "digest": {"sha256": item.payload_sha256},
        }));
    }
    let mut ev_obj = Map::new();
    ev_obj.insert(
        "testResultPayloadSha256".to_string(),
        json!(
            evidence
                .test_results
                .iter()
                .map(|r| r.payload_sha256.clone())
                .collect::<Vec<_>>()
        ),
    );
    ev_obj.insert(
        "envelopes".to_string(),
        json!(
            evidence
                .test_results
                .iter()
                .map(|r| json!({
                    "verifyRunId": r.verify_run_id,
                    "payloadSha256": r.payload_sha256,
                    "envelopeSha256": r.envelope_sha256,
                    "profile": r.profile,
                    "signerKeyid": r.signer_keyid,
                    "producerKeyids": r.producer_keyids,
                }))
                .collect::<Vec<_>>()
        ),
    );
    if !evidence.test_results.is_empty() {
        ev_obj.insert(
            "baselineCommit".to_string(),
            json!(evidence.baseline_commit),
        );
        ev_obj.insert(
            "changesPatchSha256".to_string(),
            json!(evidence.changes_patch_sha256),
        );
    }
    let mut reason_preimage = Vec::new();
    reason_preimage.extend_from_slice(nonce.as_bytes());
    reason_preimage.push(0);
    reason_preimage.extend_from_slice(reason.as_bytes());
    let reason_sha = sha256_hex(&reason_preimage);
    let policy_sha = sha256_hex(SOD_POLICY_TEXT.as_bytes());

    json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": HUMAN_APPROVAL_V2_PREDICATE_TYPE,
        "predicate": {
            "schemaVersion": 2,
            "run": {"id": run_id, "journalChainHead": {"sha256": chain_head}},
            "decision": decision,
            "scope": scope,
            "approver": {"principal": principal, "keyid": keyid, "kind": "human"},
            "requester": requester.map_or_else(|| json!({"status": "unknown"}), RequesterIdentity::binding),
            "decidedAt": decided_at,
            "expiresAt": expires_at,
            "nonce": nonce,
            "reasonCode": reason_code,
            "reasonSha256": reason_sha,
            "evidence": Value::Object(ev_obj),
            "policy": {"name": SOD_POLICY_NAME, "digest": {"sha256": policy_sha}},
        }
    })
}

fn resolve_signing_key(target: &Path, key_arg: Option<&Path>) -> PathBuf {
    if let Some(k) = key_arg {
        let exp = expand_user(k);
        return std::fs::canonicalize(&exp).unwrap_or(exp);
    }
    if let Ok(env_val) = std::env::var(KEY_ENV) {
        if !env_val.trim().is_empty() {
            let exp = expand_user(Path::new(&env_val));
            return std::fs::canonicalize(&exp).unwrap_or(exp);
        }
    }
    target
        .join(".brigade")
        .join("attestation")
        .join("signing-key")
}

pub(crate) fn run_approve(args: &RunApproveArgs) -> CommandOutcome {
    match run_approve_inner(args) {
        Ok((code, stdout)) => CommandOutcome {
            exit_code: code,
            stdout: Some(stdout),
            stderr: None,
        },
        Err(msg) => CommandOutcome::err(2, format!("error: {msg}")),
    }
}

fn run_approve_inner(args: &RunApproveArgs) -> Result<(u8, String), String> {
    let decision = decision_str(args.decision);
    let scope = scope_str(args.scope);
    let reason_code = reason_code_str(args.reason_code);
    let reason = validate_reason(&args.reason)?;
    let expires_secs = parse_duration_secs(&args.expires_in)?;

    let target = std::fs::canonicalize(expand_user(&args.target))
        .unwrap_or_else(|_| expand_user(&args.target));
    if !target.is_dir() {
        return Err(format!("--target is not a directory: {}", target.display()));
    }
    if !is_valid_run_id(&args.run_id) {
        return Err(
            "run id must contain only letters, digits, dot, underscore, or hyphen".to_string(),
        );
    }
    let runs_root = target.join(".brigade").join("runs");
    let run_dir = runs_root.join(&args.run_id);
    let run_meta_stat = std::fs::symlink_metadata(&run_dir)
        .map_err(|_| format!("run directory not found: {}", args.run_id))?;
    if run_meta_stat.file_type().is_symlink() || !run_meta_stat.is_dir() {
        return Err(format!("run directory not found: {}", args.run_id));
    }

    let mut run_meta = load_json_object(&run_dir.join("run.json"), "run.json")?;
    let tree_fingerprint = run_meta
        .get("tree_fingerprint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "run.json has no final tree_fingerprint".to_string())?
        .to_string();
    if !is_hex_40_or_64(&tree_fingerprint) {
        return Err("run final tree fingerprint is invalid".to_string());
    }

    let events = read_journal(&run_dir)?;
    let last_event = events
        .last()
        .ok_or_else(|| "lifecycle journal has no chain head".to_string())?;
    let chain_head = last_event.event_digest.clone();
    let prev_seq = last_event.sequence;
    // Approval events always use schema_version 2 (run_events.SCHEMA_VERSION);
    // v3 envelopes only allow v3 task/workspace event types.
    let schema_version = 2u64;

    let evidence = if decision == "allow" {
        collect_test_result_evidence(&target, &args.run_id, &tree_fingerprint)?
    } else {
        ApprovalEvidence::empty()
    };
    let requester = verify_recorded_request(&target, &run_dir, &events)?;

    let (now_secs, now_micros) = now_epoch_micros();
    let decided_at = format_utc_micros(now_secs, now_micros);
    let expires_at = format_utc_micros(now_secs + expires_secs, now_micros);
    let nonce = random_hex32();

    let key_path = resolve_signing_key(&target, args.key.as_deref());
    let keyid = ssh_keygen_fingerprint(&key_path)?;

    let tentative_principal = args
        .principal
        .clone()
        .unwrap_or_else(|| "principal-pending-verification".to_string());
    let mut statement = build_v2_statement(
        &args.run_id,
        &chain_head,
        &tree_fingerprint,
        &evidence,
        requester.as_ref(),
        decision,
        scope,
        &tentative_principal,
        &keyid,
        &decided_at,
        &expires_at,
        &nonce,
        reason_code,
        &reason,
    );
    let resolved_principal = match args.principal.clone() {
        Some(p) => p,
        None => {
            let probe = create_dsse_envelope(&statement, &key_path)?;
            let (found, _, _, _) =
                verify_dsse_envelope(&probe, &target, None, HUMAN_APPROVAL_V2_PREDICATE_TYPE)
                    .map_err(|_| {
                        "signing key is not trusted by the target allowed_signers policy"
                            .to_string()
                    })?;
            found
        }
    };
    if resolved_principal != tentative_principal {
        statement = build_v2_statement(
            &args.run_id,
            &chain_head,
            &tree_fingerprint,
            &evidence,
            requester.as_ref(),
            decision,
            scope,
            &resolved_principal,
            &keyid,
            &decided_at,
            &expires_at,
            &nonce,
            reason_code,
            &reason,
        );
    }
    let envelope = create_dsse_envelope(&statement, &key_path)?;
    verify_dsse_envelope(
        &envelope,
        &target,
        Some(&resolved_principal),
        HUMAN_APPROVAL_V2_PREDICATE_TYPE,
    )?;

    let workspace_key_path = resolve_signing_key(&target, None);
    let workspace_keyid = if workspace_key_path.is_file() {
        ssh_keygen_fingerprint(&workspace_key_path).ok()
    } else {
        None
    };
    let sod = evaluate_sod(
        &resolved_principal,
        &keyid,
        decision,
        expires_secs > 0,
        &evidence,
        requester.as_ref(),
        &events,
        prev_seq + 1,
        workspace_keyid.as_deref(),
    );

    let statement_sha256 = sha256_hex(&canonical_json_bytes(&statement));
    let rel_path = format!("approvals/{nonce}.json");
    let envelope_path = run_dir.join(&rel_path);
    if let Some(parent) = envelope_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create approvals dir: {err}"))?;
    }
    let env_json = serde_json::to_string_pretty(&envelope)
        .map_err(|err| format!("failed to serialize envelope: {err}"))?;
    std::fs::write(&envelope_path, format!("{env_json}\n"))
        .map_err(|err| format!("failed to write approval envelope: {err}"))?;

    let producer_keyids: Vec<String> = evidence.producer_keyids().into_iter().collect();
    let event_payload = json!({
        "decision": decision,
        "scope": scope,
        "approver_principal": resolved_principal,
        "approver_keyid": keyid,
        "subject_tree": tree_fingerprint,
        "nonce": nonce,
        "decided_at": decided_at,
        "expires_at": expires_at,
        "statement_sha256": statement_sha256,
        "attestation_path": rel_path,
        "producer_keyids": producer_keyids,
    });
    if let Err(err) = append_journal_event(
        &run_dir,
        &args.run_id,
        prev_seq,
        &chain_head,
        schema_version,
        "approval",
        event_payload,
        &format!("approval:{nonce}"),
        &decided_at,
    ) {
        let _ = std::fs::remove_file(&envelope_path);
        return Err(err);
    }

    let approval_projection = json!({
        "decision": decision,
        "scope": scope,
        "approver_principal": resolved_principal,
        "decided_at": decided_at,
        "expires_at": expires_at,
        "reason": reason,
        "nonce": nonce,
        "statement_sha256": statement_sha256,
        "approver_keyid": keyid,
        "subject_tree": tree_fingerprint,
        "attestation_path": rel_path,
        "sod": sod,
    });
    run_meta.insert("approval".to_string(), approval_projection);
    let tmp_run = run_dir.join(format!("run.json.tmp.{}", std::process::id()));
    let run_bytes = serde_json::to_string_pretty(&Value::Object(run_meta))
        .map_err(|err| format!("failed to serialize run.json: {err}"))?;
    std::fs::write(&tmp_run, format!("{run_bytes}\n"))
        .map_err(|err| format!("failed to write run.json: {err}"))?;
    std::fs::rename(&tmp_run, run_dir.join("run.json"))
        .map_err(|err| format!("failed to update run.json: {err}"))?;

    let sod_result = sod
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or("FAILED");
    let mut lines = vec![
        format!("approval: {decision}"),
        format!("sod: {sod_result}"),
    ];
    if let Some(checks) = sod.get("checks").and_then(Value::as_array) {
        for c in checks {
            let cid = c.get("id").and_then(Value::as_str).unwrap_or("");
            let cst = c.get("status").and_then(Value::as_str).unwrap_or("");
            lines.push(format!("- {cid}: {cst}"));
        }
    }
    let exit_code = if sod_result == "PASSED" { 0 } else { 3 };
    Ok((exit_code, lines.join("\n")))
}
