//! `mls-sidecar` - a JSON-lines stdio wrapper around OpenMLS (RFC 9420).
//!
//! Machine Mail's Python daemon never links MLS code. It spawns this process
//! and exchanges one JSON object per line: one request in, one response out.
//! Every response is either `{"ok": true, ...}` or
//! `{"ok": false, "error": "..."}`; a bad request never kills the process.
//!
//! State is in memory only. One process is one MLS member (`new`) holding its
//! signature key and key-package material in an in-memory provider, plus the
//! groups it created or joined. A restart loses that state by design: the
//! caller creates a new member or joins again from a Welcome.
//!
//! Operations (`group_id` is the lowercase-hex MLS group id):
//!
//! | request | response |
//! |---|---|
//! | `{"op":"new","name":"alice"}` | `member_id`, `name`, `ciphersuite` |
//! | `{"op":"keypackage"}` | `keypackage_b64` (MLSMessage) |
//! | `{"op":"group_create","members":[kp_b64,...]}` | `group_id`, `welcome_b64`, `commit_b64` |
//! | `{"op":"welcome","group_id":"..."}` | `welcome_b64` |
//! | `{"op":"join","welcome_b64":"..."}` | `group_id` |
//! | `{"op":"encrypt","group_id":"...","plaintext_b64":"..."}` | `ciphertext_b64` |
//! | `{"op":"decrypt","group_id":"...","ciphertext_b64":"..."}` | `plaintext_b64` (application) or `commit_merged`/`proposal_stored` |

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde_json::{json, Map, Value};

/// The one ciphersuite this sidecar speaks: X25519 / AES-128-GCM / SHA-256 /
/// Ed25519 (MLS ciphersuite 0x0001).
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

type OpResult = Result<Value, String>;

struct Member {
    credential_with_key: CredentialWithKey,
    signer: SignatureKeyPair,
}

struct State {
    provider: OpenMlsRustCrypto,
    member: Option<Member>,
    /// Joined or created groups, keyed by lowercase-hex group id.
    groups: HashMap<String, MlsGroup>,
    /// Welcomes produced by `group_create`, waiting for `welcome`.
    welcomes: HashMap<String, Vec<u8>>,
}

impl State {
    fn new() -> Self {
        Self {
            provider: OpenMlsRustCrypto::default(),
            member: None,
            groups: HashMap::new(),
            welcomes: HashMap::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn b64_decode(value: &Value, field: &str) -> Result<Vec<u8>, String> {
    let text = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field {field:?}"))?;
    B64.decode(text)
        .map_err(|error| format!("{field} is not valid base64: {error}"))
}

fn string_field<'a>(value: &'a Value, field: &str) -> Result<&'a str, String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field {field:?}"))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn parse_mls_message(bytes: &[u8]) -> Result<MlsMessageIn, String> {
    let mut reader = bytes;
    MlsMessageIn::tls_deserialize(&mut reader)
        .map_err(|error| format!("cannot parse MLS message: {error}"))
}

fn key_package_from_bytes(
    bytes: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<KeyPackage, String> {
    match parse_mls_message(bytes)?.extract() {
        MlsMessageBodyIn::KeyPackage(key_package) => key_package
            .validate(crypto, ProtocolVersion::Mls10)
            .map_err(|error| format!("invalid KeyPackage: {error}")),
        _ => Err("expected an MLS KeyPackage message".to_string()),
    }
}

fn welcome_from_bytes(bytes: &[u8]) -> Result<Welcome, String> {
    match parse_mls_message(bytes)?.extract() {
        MlsMessageBodyIn::Welcome(welcome) => Ok(welcome),
        _ => Err("expected an MLS Welcome message".to_string()),
    }
}

fn member(state: &State) -> Result<&Member, String> {
    state
        .member
        .as_ref()
        .ok_or_else(|| "no member in this process: send {\"op\":\"new\"} first".to_string())
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build()
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn op_new(state: &mut State, request: &Value) -> OpResult {
    let name = request
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("member")
        .to_string();
    let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
        .map_err(|error| format!("signature key generation failed: {error}"))?;
    signer
        .store(state.provider.storage())
        .map_err(|error| format!("cannot store signature key: {error}"))?;
    let credential = BasicCredential::new(name.as_bytes().to_vec());
    let credential_with_key = CredentialWithKey {
        credential: credential.into(),
        signature_key: signer.to_public_vec().into(),
    };
    let member_id = hex(&signer.to_public_vec());
    state.member = Some(Member {
        credential_with_key,
        signer,
    });
    // A new member invalidates any group state from the previous one.
    state.groups.clear();
    state.welcomes.clear();
    Ok(json!({
        "member_id": member_id,
        "name": name,
        "ciphersuite": format!("0x{:04x}", u16::from(CIPHERSUITE)),
    }))
}

fn op_keypackage(state: &mut State, _request: &Value) -> OpResult {
    let member = member(state)?;
    let bundle = KeyPackage::builder()
        .build(
            CIPHERSUITE,
            &state.provider,
            &member.signer,
            member.credential_with_key.clone(),
        )
        .map_err(|error| format!("cannot build KeyPackage: {error}"))?;
    // `build` already stored the private key material in the provider.
    let message = MlsMessageOut::from(bundle.into_key_package());
    let bytes = message
        .to_bytes()
        .map_err(|error| format!("cannot serialize KeyPackage: {error}"))?;
    Ok(json!({ "keypackage_b64": b64_encode(&bytes) }))
}

fn op_group_create(state: &mut State, request: &Value) -> OpResult {
    let member = member(state)?;
    let values = request
        .get("members")
        .and_then(Value::as_array)
        .ok_or_else(|| "members must be an array of base64 KeyPackages".to_string())?;
    let mut key_packages = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        let text = value
            .as_str()
            .ok_or_else(|| format!("members[{index}] must be a base64 string"))?;
        let bytes = B64
            .decode(text)
            .map_err(|error| format!("members[{index}] is not valid base64: {error}"))?;
        key_packages.push(key_package_from_bytes(
            &bytes,
            state.provider.crypto(),
        )?);
    }

    let mut group = MlsGroup::builder()
        .ciphersuite(CIPHERSUITE)
        // Put the ratchet tree in the Welcome so joiners need nothing else.
        .use_ratchet_tree_extension(true)
        .build(
            &state.provider,
            &member.signer,
            member.credential_with_key.clone(),
        )
        .map_err(|error| format!("cannot create group: {error}"))?;
    let (commit, welcome, _group_info) = group
        .add_members(&state.provider, &member.signer, &key_packages)
        .map_err(|error| format!("cannot add members: {error}"))?;
    group
        .merge_pending_commit(&state.provider)
        .map_err(|error| format!("cannot merge own commit: {error}"))?;

    let group_id = hex(group.group_id().as_slice());
    let welcome_bytes = welcome
        .to_bytes()
        .map_err(|error| format!("cannot serialize Welcome: {error}"))?;
    let commit_bytes = commit
        .to_bytes()
        .map_err(|error| format!("cannot serialize Commit: {error}"))?;
    state.groups.insert(group_id.clone(), group);
    state
        .welcomes
        .insert(group_id.clone(), welcome_bytes.clone());
    Ok(json!({
        "group_id": group_id,
        "welcome_b64": b64_encode(&welcome_bytes),
        "commit_b64": b64_encode(&commit_bytes),
        "member_count": key_packages.len() + 1,
    }))
}

fn op_welcome(state: &mut State, request: &Value) -> OpResult {
    let group_id = string_field(request, "group_id")?;
    let welcome = state
        .welcomes
        .get(group_id)
        .ok_or_else(|| format!("no pending Welcome for group {group_id}"))?;
    Ok(json!({
        "group_id": group_id,
        "welcome_b64": b64_encode(welcome),
    }))
}

fn op_join(state: &mut State, request: &Value) -> OpResult {
    let bytes = b64_decode(request, "welcome_b64")?;
    let welcome = welcome_from_bytes(&bytes)?;
    let group = StagedWelcome::new_from_welcome(&state.provider, &join_config(), welcome, None)
        .map_err(|error| format!("cannot stage Welcome: {error}"))?
        .into_group(&state.provider)
        .map_err(|error| format!("cannot join group: {error}"))?;
    let group_id = hex(group.group_id().as_slice());
    state.groups.insert(group_id.clone(), group);
    Ok(json!({ "group_id": group_id }))
}

fn op_encrypt(state: &mut State, request: &Value) -> OpResult {
    let group_id = string_field(request, "group_id")?.to_string();
    let plaintext = b64_decode(request, "plaintext_b64")?;
    let State {
        provider,
        member,
        groups,
        ..
    } = state;
    let member = member
        .as_ref()
        .ok_or_else(|| "no member in this process: send {\"op\":\"new\"} first".to_string())?;
    let group = groups
        .get_mut(&group_id)
        .ok_or_else(|| format!("unknown group {group_id}"))?;
    let message = group
        .create_message(provider, &member.signer, &plaintext)
        .map_err(|error| format!("cannot encrypt: {error}"))?;
    let bytes = message
        .to_bytes()
        .map_err(|error| format!("cannot serialize ciphertext: {error}"))?;
    Ok(json!({
        "group_id": group_id,
        "ciphertext_b64": b64_encode(&bytes),
    }))
}

fn op_decrypt(state: &mut State, request: &Value) -> OpResult {
    let group_id = string_field(request, "group_id")?.to_string();
    let bytes = b64_decode(request, "ciphertext_b64")?;
    let message = parse_mls_message(&bytes)?
        .try_into_protocol_message()
        .map_err(|error| format!("not an MLS protocol message: {error}"))?;
    let group = state
        .groups
        .get_mut(&group_id)
        .ok_or_else(|| format!("unknown group {group_id}"))?;
    let processed = group
        .process_message(&state.provider, message)
        .map_err(|error| format!("cannot decrypt: {error}"))?;
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(application) => Ok(json!({
            "group_id": group_id,
            "kind": "application",
            "plaintext_b64": b64_encode(&application.into_bytes()),
        })),
        ProcessedMessageContent::StagedCommitMessage(commit) => {
            group
                .merge_staged_commit(&state.provider, *commit)
                .map_err(|error| format!("cannot merge incoming commit: {error}"))?;
            Ok(json!({ "group_id": group_id, "kind": "commit", "commit_merged": true }))
        }
        ProcessedMessageContent::ProposalMessage(proposal) => {
            group
                .store_pending_proposal(state.provider.storage(), *proposal)
                .map_err(|error| format!("cannot store proposal: {error}"))?;
            Ok(json!({ "group_id": group_id, "kind": "proposal", "proposal_stored": true }))
        }
        other => Err(format!("unsupported MLS message content: {other:?}")),
    }
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

fn handle_line(state: &mut State, line: &str) -> Value {
    let request: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => return json!({ "ok": false, "error": format!("invalid JSON: {error}") }),
    };
    let Some(op) = request.get("op").and_then(Value::as_str).map(str::to_string) else {
        return json!({ "ok": false, "error": "missing string field \"op\"" });
    };
    let result = match op.as_str() {
        "new" => op_new(state, &request),
        "keypackage" => op_keypackage(state, &request),
        "group_create" => op_group_create(state, &request),
        "welcome" => op_welcome(state, &request),
        "join" => op_join(state, &request),
        "encrypt" => op_encrypt(state, &request),
        "decrypt" => op_decrypt(state, &request),
        other => Err(format!("unknown op {other:?}")),
    };
    match result {
        Ok(payload) => {
            let mut map = Map::new();
            map.insert("ok".to_string(), Value::Bool(true));
            if let Value::Object(payload) = payload {
                map.extend(payload);
            }
            Value::Object(map)
        }
        Err(error) => json!({ "ok": false, "error": error }),
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut state = State::new();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({ "ok": false, "error": format!("stdin read error: {error}") })
                );
                let _ = out.flush();
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let response = handle_line(&mut state, &line);
        if writeln!(out, "{response}").is_err() {
            break;
        }
        if out.flush().is_err() {
            break;
        }
    }
}
