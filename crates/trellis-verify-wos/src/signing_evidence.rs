//! Independent Formspec signing and receipt checks for offline proof reports.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use integrity_canonical::{
    CANONICALIZATION_PROFILE, DOMAIN_SEPARATOR_BYTE, RESPONSE_HANDOFF_DOMAIN,
    canonical_response_signed_payload_bytes,
};
use integrity_cbor::{
    Value, decode_cbor_value, map_lookup_array, map_lookup_bytes, map_lookup_map,
    map_lookup_optional_value, map_lookup_text, sha256_bytes,
};
use integrity_cose::{
    COSE_ALG_EDDSA, CoseSign1, decode_cose_sign1_array, decode_cose_sign1_with_method_uri,
    verify_ed25519_sign1,
};
use integrity_signature::{VerificationReceipt, canonical_receipt_payload_bytes_with_domain};
use integrity_verify::trellis::{DomainEvent, DomainExport};
use serde::Deserialize;

use crate::event_types::wos_signature_affirmation_event_type;
use crate::proof_output::{digest_ref, finding, nonempty};
use crate::proof_report::{
    CustodyReceiptItem, FindingSeverity, ORIGINAL_SIGNATURE_PROOF_UNCHECKED,
    SigningActVerificationItem, VerificationFinding,
};
use crate::records::{SignatureAffirmationRecordDetails, parse_signature_affirmation_record};

const SIGNATURE_METHOD: &str = "urn:formspec:sig-method:ed25519-cose-sign1@1";
const RECEIPT_METHOD: &str = "urn:formspec:receipt-method:ed25519-cose-sign1@1";
const RECEIPT_DOMAIN: &str = "formspec.verification.receipt.v1";
const CERTIFICATE_EVIDENCE: &str = "wos.certificate-signing-evidence.v1";
const USER_ATTESTATION: &str = "trellis.user-content-attestation.v1";

/// Maximum size of the offline evidence JSON file.
pub const MAX_SIGNING_EVIDENCE_BYTES: usize = 32 * 1024 * 1024;

/// Original proof bytes for one WOS signing act.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OriginalSigningActEvidence {
    pub act_id: String,
    #[serde(deserialize_with = "base64_bytes")]
    pub response_bytes: Vec<u8>,
    #[serde(deserialize_with = "base64_bytes")]
    pub signed_payload_bytes: Vec<u8>,
    #[serde(deserialize_with = "base64_bytes")]
    pub cose_sign1: Vec<u8>,
}

/// Exact issued COSE receipt for one WOS signing act.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedCustodyReceiptEvidence {
    pub act_id: String,
    #[serde(deserialize_with = "base64_bytes")]
    pub cose_sign1: Vec<u8>,
}

/// An independently trusted Ed25519 key for a specific signing identity.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedSigningKey {
    pub signer_id: String,
    #[serde(deserialize_with = "base64_bytes")]
    pub key_id: Vec<u8>,
    #[serde(deserialize_with = "base64_bytes")]
    pub public_key: [u8; 32],
}

/// An independently trusted deployment Ed25519 receipt key.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedReceiptKey {
    #[serde(deserialize_with = "base64_bytes")]
    pub key_id: Vec<u8>,
    #[serde(deserialize_with = "base64_bytes")]
    pub public_key: [u8; 32],
}

/// Independently supplied proof bytes and explicitly selected public trust.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfflineSigningEvidence {
    pub signing_keys: Vec<TrustedSigningKey>,
    pub receipt_keys: Vec<TrustedReceiptKey>,
    pub signing_acts: Vec<OriginalSigningActEvidence>,
    pub custody_receipts: Vec<SignedCustodyReceiptEvidence>,
}

/// Loads the format in `specs/offline-signing-evidence.md`.
///
/// # Errors
/// Refuses oversized input, malformed JSON, and invalid encodings.
pub fn signing_evidence_from_json(bytes: &[u8]) -> Result<OfflineSigningEvidence, String> {
    if bytes.len() > MAX_SIGNING_EVIDENCE_BYTES {
        return Err("offline signing evidence exceeds limit".into());
    }
    serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid offline signing evidence: {error}"))
}

fn base64_bytes<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: TryFrom<Vec<u8>>,
{
    use serde::de::Error as _;
    let encoded = String::deserialize(deserializer)?;
    let bytes = STANDARD.decode(encoded).map_err(D::Error::custom)?;
    T::try_from(bytes).map_err(|_| D::Error::custom("invalid byte string length"))
}

#[derive(Default)]
pub(crate) struct SigningChecks {
    pub(crate) acts: Vec<SigningActVerificationItem>,
    pub(crate) receipts: Vec<CustodyReceiptItem>,
    pub(crate) failures: Vec<VerificationFinding>,
    pub(crate) incomplete: Vec<VerificationFinding>,
    pub(crate) verified_certificates: BTreeSet<u64>,
}

#[derive(Default)]
struct ReceiptBinding {
    body: Option<VerificationReceipt>,
    affirmation_bytes: Option<Vec<u8>>,
    issued_bytes: Option<Vec<u8>>,
}

impl ReceiptBinding {
    fn is_required(&self) -> bool {
        self.affirmation_bytes.is_some() || self.issued_bytes.is_some()
    }
}

struct CheckedAct<'a> {
    original_signature: Option<&'a [u8]>,
    verified: bool,
    signer_id: Option<String>,
    intent: Option<String>,
    key_id: Option<String>,
    receipt: ReceiptBinding,
}

struct CertificateSigningEvent {
    hash: Vec<u8>,
    receipt: Option<Vec<u8>>,
    user_attestation_ref: Option<Vec<u8>>,
}

pub(crate) fn check_signing_evidence(
    export: &DomainExport<'_>,
    evidence: Option<&OfflineSigningEvidence>,
) -> SigningChecks {
    let mut checks = SigningChecks::default();
    let mut evidence_by_act = BTreeMap::new();
    if let Some(evidence) = evidence {
        for act in &evidence.signing_acts {
            if act.act_id.is_empty() || evidence_by_act.insert(act.act_id.as_str(), act).is_some() {
                refuse(
                    &mut checks.failures,
                    "signing_evidence_ambiguous",
                    "Signing evidence must identify one input per act",
                    &act.act_id,
                );
            }
        }
    }

    let mut checked_by_event = BTreeMap::new();
    let mut events_by_act: BTreeMap<String, Vec<[u8; 32]>> = BTreeMap::new();
    for event in export
        .events
        .iter()
        .filter(|event| event.event_type == wos_signature_affirmation_event_type())
    {
        let record = event.payload.as_deref().and_then(|payload| {
            parse_signature_affirmation_record(payload, &event.event_type).ok()
        });
        let mut item = signing_act_item(event, record.as_ref());
        let act_id = record
            .as_ref()
            .and_then(|record| record.signing_act_id.as_deref())
            .filter(|id| !id.is_empty());
        let provided = act_id.and_then(|id| evidence_by_act.get(id));
        let receipt = match (record.as_ref(), provided, evidence) {
            (Some(record), Some(provided), Some(evidence)) => check_original(
                event,
                record,
                provided,
                &evidence.signing_keys,
                &mut item,
                &mut checks.failures,
            ),
            _ => ReceiptBinding::default(),
        };
        let verified =
            item.signature_valid == Some(true) && item.digest_matches_payload == Some(true);
        if item.signature_valid.is_none() || item.digest_matches_payload.is_none() {
            checks.incomplete.push(finding(
                ORIGINAL_SIGNATURE_PROOF_UNCHECKED,
                FindingSeverity::Error,
                "Independent original signature or payload evidence is unavailable",
                Some(item.act_id.clone()),
            ));
        }
        if let Some(id) = act_id {
            events_by_act
                .entry(id.to_owned())
                .or_default()
                .push(event.canonical_event_hash);
        }
        checked_by_event.insert(
            event.canonical_event_hash,
            CheckedAct {
                verified,
                original_signature: provided.map(|act| act.cose_sign1.as_slice()),
                signer_id: item.signer_identity.clone(),
                intent: item.intent.clone(),
                key_id: item.key_id.clone(),
                receipt,
            },
        );
        checks.acts.push(item);
    }

    if let Some(evidence) = evidence {
        for act_id in evidence_by_act
            .keys()
            .filter(|id| !events_by_act.contains_key(**id))
        {
            refuse(
                &mut checks.failures,
                "signing_act_unbound",
                "Signing evidence does not identify an archived signing act",
                act_id,
            );
        }
        let verified_receipts = check_receipts(
            export,
            evidence,
            &events_by_act,
            &checked_by_event,
            &mut checks,
        );
        match certificate_signing_events(export) {
            Ok((certificates, attestations)) => {
                for (index, rows) in certificates {
                    let mut complete = true;
                    for row in &rows {
                        complete &= check_certificate_signing_event(
                            row,
                            &checked_by_event,
                            &verified_receipts,
                            &attestations,
                            &mut checks.failures,
                        );
                    }
                    if complete {
                        checks.verified_certificates.insert(index as u64);
                    }
                }
            }
            Err(message) => checks.failures.push(finding(
                "certificate_signing_evidence_malformed",
                FindingSeverity::Error,
                &message,
                None,
            )),
        }
    }
    checks
}

fn signing_act_item(
    event: &DomainEvent,
    record: Option<&SignatureAffirmationRecordDetails>,
) -> SigningActVerificationItem {
    SigningActVerificationItem {
        act_id: record
            .and_then(|record| nonempty(record.signing_act_id.clone()))
            .unwrap_or_else(|| digest_ref(event.canonical_event_hash)),
        signer_identity: record.and_then(|record| nonempty(Some(record.signer_id.clone()))),
        asserted_role: record.and_then(|record| nonempty(Some(record.role.clone()))),
        algorithm: None,
        key_id: None,
        signed_at: record.and_then(|record| parse_time(&record.signed_at)),
        signature_valid: None,
        digest_matches_payload: None,
        payload_digest: record.and_then(|record| nonempty(record.signed_payload_digest.clone())),
        intent: record.and_then(|record| nonempty(record.signing_intent.clone())),
    }
}

fn check_original(
    event: &DomainEvent,
    record: &SignatureAffirmationRecordDetails,
    evidence: &OriginalSigningActEvidence,
    keys: &[TrustedSigningKey],
    item: &mut SigningActVerificationItem,
    failures: &mut Vec<VerificationFinding>,
) -> ReceiptBinding {
    let response = response_json(&evidence.response_bytes);
    let signature_valid = check_original_cose(record, evidence, keys, item);
    item.signature_valid = Some(signature_valid);
    if !signature_valid {
        refuse(
            failures,
            "original_signature_invalid",
            "The original COSE signature, signing method, or trusted signer key did not verify",
            &item.act_id,
        );
    }

    let affirmation = event
        .payload
        .as_deref()
        .and_then(|payload| decode_cbor_value(payload).ok());
    let data = affirmation
        .as_ref()
        .and_then(Value::as_map)
        .and_then(|record| map_lookup_map(record, "data").ok())
        .unwrap_or_default();
    let response_matches = match response_hash(data, &record.formspec_response_ref) {
        Ok(hash) => hash.map(|hash| hash == sha256_bytes(&evidence.response_bytes)),
        Err(()) => Some(false),
    };
    let payload_matches = match (
        record.signed_payload_digest.as_deref(),
        record.signed_payload_digest_algorithm.as_deref(),
    ) {
        (Some(digest), Some("sha-256")) => {
            Some(sha256_hex(digest) == Some(sha256_bytes(&evidence.signed_payload_bytes)))
        }
        (Some(_), Some(_)) => Some(false),
        _ => None,
    };
    let preimage_matches = canonical_response_signed_payload_bytes(response)
        .is_ok_and(|bytes| bytes == evidence.signed_payload_bytes);
    for (matches, code, message) in [
        (
            response_matches,
            "response_hash_mismatch",
            "The full Response bytes differ from the archived response hash",
        ),
        (
            payload_matches,
            "signed_payload_digest_mismatch",
            "The signed bytes differ from the affirmed SHA-256 payload digest",
        ),
        (
            Some(preimage_matches),
            "signed_payload_preimage_mismatch",
            "The signed bytes differ from the canonical signing preimage of the Response",
        ),
    ] {
        if matches == Some(false) {
            refuse(failures, code, message, &item.act_id);
        }
    }
    item.digest_matches_payload = match (response_matches, payload_matches, preimage_matches) {
        (Some(false), _, _) | (_, Some(false), _) | (_, _, false) => Some(false),
        (Some(true), Some(true), true) => Some(true),
        _ => None,
    };

    let response: serde_json::Value = match serde_json::from_slice(response) {
        Ok(response) => response,
        Err(_) => {
            if signature_valid {
                item.signature_valid = None;
            }
            return ReceiptBinding::default();
        }
    };
    let signature = match authored_signature(&response, record) {
        Ok(signature) => signature,
        Err(message) => {
            refuse(
                failures,
                "original_signature_binding_mismatch",
                message,
                &item.act_id,
            );
            item.signature_valid = Some(false);
            return ReceiptBinding::default();
        }
    };
    if decode_base64(signature["signatureValue"].as_str())
        .as_deref()
        .ok()
        != Some(evidence.cose_sign1.as_slice())
    {
        refuse(
            failures,
            "original_signature_binding_mismatch",
            "The supplied signature bytes differ from the authored signature",
            &item.act_id,
        );
        item.signature_valid = Some(false);
    }
    match receipt_binding(data, signature) {
        Ok(binding) => binding,
        Err(message) => {
            refuse(
                failures,
                "custody_receipt_binding_mismatch",
                &message,
                &item.act_id,
            );
            ReceiptBinding::default()
        }
    }
}

fn check_original_cose(
    record: &SignatureAffirmationRecordDetails,
    evidence: &OriginalSigningActEvidence,
    keys: &[TrustedSigningKey],
    item: &mut SigningActVerificationItem,
) -> bool {
    let Ok(cose) = ed25519_cose(&evidence.cose_sign1, SIGNATURE_METHOD) else {
        return false;
    };
    let Some(kid) = cose.kid() else { return false };
    item.algorithm = Some("Ed25519".into());
    item.key_id = Some(STANDARD.encode(kid));
    let mut trusted = keys
        .iter()
        .filter(|key| key.signer_id == record.signer_id && key.key_id == kid);
    let Some(key) = trusted.next() else {
        return false;
    };
    trusted.next().is_none()
        && verify_ed25519_sign1(
            key.public_key,
            &evidence.cose_sign1,
            Some(&evidence.signed_payload_bytes),
        )
        .unwrap_or(false)
}

fn response_json(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_prefix(RESPONSE_HANDOFF_DOMAIN.as_bytes())
        .and_then(|bytes| bytes.strip_prefix(&[DOMAIN_SEPARATOR_BYTE]))
        .unwrap_or(bytes)
}

fn response_hash(
    data: &[(Value, Value)],
    source_response_ref: &str,
) -> Result<Option<[u8; 32]>, ()> {
    let reference = source_response_ref
        .strip_prefix("sha256:")
        .map(|digest| sha256_hex(digest).ok_or(()))
        .transpose()?;
    let explicit = map_lookup_optional_value(data, "responseHash")
        .map(|hash| {
            hash.as_text()
                .and_then(|hash| hash.strip_prefix("sha256:"))
                .and_then(sha256_hex)
                .ok_or(())
        })
        .transpose()?;
    if reference.is_some() && explicit.is_some() && reference != explicit {
        return Err(());
    }
    Ok(reference.or(explicit))
}

fn authored_signature<'a>(
    response: &'a serde_json::Value,
    record: &SignatureAffirmationRecordDetails,
) -> Result<&'a serde_json::Value, &'static str> {
    let signatures = response["authoredSignatures"]
        .as_array()
        .ok_or("The Response has no authored signatures")?;
    let mut matching = signatures.iter().filter(|signature| {
        if let Some(source_id) = record.source_signature_id.as_deref() {
            signature["signatureId"].as_str() == Some(source_id)
        } else {
            signature["signingActId"].as_str() == record.signing_act_id.as_deref()
        }
    });
    let signature = matching
        .next()
        .ok_or("The affirmed signature ID is absent from the Response")?;
    let signed_payload = &signature["signedPayload"];
    if matching.next().is_some()
        || signature
            .get("signingActId")
            .is_some_and(|id| id.as_str() != record.signing_act_id.as_deref())
        || signature["signerId"].as_str() != Some(&record.signer_id)
        || signature["signingIntent"].as_str() != record.signing_intent.as_deref()
        || signed_payload["digestAlgorithm"].as_str() != Some("sha-256")
        || signed_payload["canonicalization"].as_str() != Some(CANONICALIZATION_PROFILE)
        || signed_payload["signingIntent"].as_str() != record.signing_intent.as_deref()
        || signed_payload["signedAt"].as_str().and_then(parse_time) != parse_time(&record.signed_at)
        || signed_payload["digest"].as_str().and_then(sha256_hex)
            != record.signed_payload_digest.as_deref().and_then(sha256_hex)
    {
        return Err("The authored signature fields differ from the WOS affirmation");
    }
    Ok(signature)
}

fn receipt_binding(
    data: &[(Value, Value)],
    signature: &serde_json::Value,
) -> Result<ReceiptBinding, String> {
    let affirmation_bytes = map_lookup_optional_value(data, "verificationReceipt")
        .map(|value| decode_base64(value.as_text()))
        .transpose()?;
    let body = signature
        .get("verificationReceipt")
        .map(|value| {
            let body: VerificationReceipt = serde_json::from_value(value.clone())
                .map_err(|_| "The authored verification receipt is malformed")?;
            if serde_json::to_value(&body).as_ref().ok() != Some(value)
                || body.adapter.id.as_str().split_once(':').is_none()
                || body.adapter.version.as_str().is_empty()
                || body.method_registry_version.as_str().is_empty()
                || body.key.r#ref.as_str().is_empty()
            {
                return Err("The authored verification receipt does not match the receipt shape");
            }
            Ok(body)
        })
        .transpose()?;
    let issued_bytes = body
        .as_ref()
        .and_then(|body| body.receipt_bytes.as_deref())
        .map(|encoded| decode_base64(Some(encoded)))
        .transpose()?;
    if let (Some(affirmation), Some(issued)) = (&affirmation_bytes, &issued_bytes)
        && affirmation != issued
    {
        return Err(
            "The archived affirmation and authored Response retain different receipts".into(),
        );
    }
    Ok(ReceiptBinding {
        body,
        affirmation_bytes,
        issued_bytes,
    })
}

fn sha256_hex(digest: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(digest, &mut bytes).ok()?;
    Some(bytes)
}

fn decode_base64(encoded: Option<&str>) -> Result<Vec<u8>, String> {
    encoded
        .and_then(|encoded| STANDARD.decode(encoded).ok())
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| "Missing or malformed base64 evidence bytes".into())
}

fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|time| time.to_utc())
}

fn ed25519_cose(bytes: &[u8], method: &str) -> Result<CoseSign1, String> {
    let (cose, actual) =
        decode_cose_sign1_with_method_uri(bytes, method).map_err(|error| error.to_string())?;
    // The shared decoder validates the CBOR map. The exact labels also exclude
    // substrate-only headers and unexpected protected parameters.
    let protected =
        decode_cbor_value(cose.protected_header()).map_err(|error| error.to_string())?;
    if cose.alg() != Some(COSE_ALG_EDDSA)
        || actual != method
        || protected.as_map().is_none_or(|fields| fields.len() != 3)
        || cose.kid().is_none_or(|key_id| key_id.is_empty())
    {
        return Err("Unexpected Ed25519 COSE protected header".into());
    }
    Ok(cose)
}

fn refuse(failures: &mut Vec<VerificationFinding>, code: &str, message: &str, target: &str) {
    failures.push(finding(
        code,
        FindingSeverity::Error,
        message,
        nonempty(Some(target.into())),
    ));
}

fn check_receipts(
    export: &DomainExport<'_>,
    evidence: &OfflineSigningEvidence,
    events_by_act: &BTreeMap<String, Vec<[u8; 32]>>,
    acts: &BTreeMap<[u8; 32], CheckedAct<'_>>,
    checks: &mut SigningChecks,
) -> BTreeMap<[u8; 32], Vec<u8>> {
    let substrate_keys = export
        .members
        .get("030-signing-key-registry.cbor")
        .and_then(|bytes| decode_cbor_value(bytes).ok())
        .and_then(|value| value.into_array().ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|row| map_lookup_bytes(row.as_map()?, "pubkey").ok())
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    let mut verified = BTreeMap::new();
    for receipt in &evidence.custody_receipts {
        let target = digest_ref(sha256_bytes(&receipt.cose_sign1));
        let mut item = CustodyReceiptItem {
            receipt_id: target.clone(),
            signer_class: "deployment".into(),
            issued_at: None,
            cose_valid: None,
        };
        if !seen.insert(receipt.act_id.as_str()) {
            refuse(
                &mut checks.failures,
                "receipt_evidence_ambiguous",
                "Custody evidence must identify one issued receipt per act",
                &receipt.act_id,
            );
        }
        let events = events_by_act.get(&receipt.act_id);
        if events.is_none() {
            refuse(
                &mut checks.failures,
                "custody_receipt_unbound",
                "Custody receipt does not identify an archived signing act",
                &receipt.act_id,
            );
        }
        item.issued_at = events
            .into_iter()
            .flatten()
            .find_map(|event| parse_time(&acts[event].receipt.body.as_ref()?.verified_at));
        let result = ed25519_cose(&receipt.cose_sign1, RECEIPT_METHOD).and_then(|cose| {
            if cose.payload().is_some() {
                return Err("Receipt COSE_Sign1 must have a detached payload".into());
            }
            let mut keys = evidence
                .receipt_keys
                .iter()
                .filter(|key| Some(key.key_id.as_slice()) == cose.kid());
            let key = keys.next().ok_or("The receipt signer key is not trusted")?;
            if keys.next().is_some()
                || substrate_keys.contains(key.public_key.as_slice())
                || evidence
                    .signing_keys
                    .iter()
                    .any(|signer| signer.public_key == key.public_key)
            {
                return Err(
                    "The receipt key is ambiguous or shared with a different signing role".into(),
                );
            }
            Ok(key)
        });
        match result {
            Ok(key) => {
                let mut outcome = None;
                for hash in events.into_iter().flatten() {
                    let act = &acts[hash];
                    if let Some(body) = &act.receipt.body {
                        let issued_at = parse_time(&body.verified_at);
                        let preimage =
                            canonical_receipt_payload_bytes_with_domain(body, RECEIPT_DOMAIN);
                        let valid = preimage.is_ok_and(|bytes| {
                            verify_ed25519_sign1(key.public_key, &receipt.cose_sign1, Some(&bytes))
                                .unwrap_or(false)
                        });
                        outcome = Some(outcome.unwrap_or(true) && valid);
                        if !body.is_verified()
                            || body.method.as_str() != SIGNATURE_METHOD
                            || act.key_id.as_deref() != Some(body.key.r#ref.as_str())
                            || issued_at.is_none()
                            || issued_at != item.issued_at
                            || act.receipt.issued_bytes.as_deref()
                                != Some(receipt.cose_sign1.as_slice())
                            || act
                                .receipt
                                .affirmation_bytes
                                .as_deref()
                                .is_some_and(|bytes| bytes != receipt.cose_sign1)
                        {
                            refuse(
                                &mut checks.failures,
                                "custody_receipt_binding_mismatch",
                                "The receipt result, signing key, time, or bytes differ from the authenticated signing evidence",
                                &target,
                            );
                        } else if valid {
                            verified.insert(*hash, receipt.cose_sign1.clone());
                        }
                    }
                }
                if let Some(valid) = outcome {
                    item.cose_valid = Some(valid);
                    if !valid {
                        refuse(
                            &mut checks.failures,
                            "custody_receipt_signature_invalid",
                            "The detached Formspec receipt signature did not verify",
                            &target,
                        );
                    }
                } else {
                    checks.incomplete.push(finding(
                        "custody_receipt_body_unchecked",
                        FindingSeverity::Error,
                        "The signed Response receipt body is unavailable",
                        Some(target.clone()),
                    ));
                }
            }
            Err(message) => {
                item.cose_valid = Some(false);
                refuse(
                    &mut checks.failures,
                    "custody_receipt_signature_invalid",
                    &message,
                    &target,
                );
            }
        }
        checks.receipts.push(item);
    }
    verified
}

type CertificateEvidenceByEvent = BTreeMap<usize, Vec<CertificateSigningEvent>>;
struct CorroboratingAttestation {
    target: Vec<u8>,
    signer: String,
    intent: String,
    formspec_signature: Option<Vec<u8>>,
}

type UserAttestations = BTreeMap<Vec<u8>, CorroboratingAttestation>;

fn certificate_signing_events(
    export: &DomainExport<'_>,
) -> Result<(CertificateEvidenceByEvent, UserAttestations), String> {
    let bytes = export
        .members
        .get("010-events.cbor")
        .ok_or("Verified events are unavailable")?;
    let signed = decode_cose_sign1_array(bytes).map_err(|error| error.to_string())?;
    if signed.len() != export.events.len() {
        return Err("Verified event index is incomplete".into());
    }
    let mut certificates = BTreeMap::new();
    let mut attestations = BTreeMap::new();
    for (index, (signed, event)) in signed.iter().zip(export.events).enumerate() {
        if !matches!(
            event.event_type.as_str(),
            "trellis.certificate-of-completion.v1"
                | "trellis.certificate-of-completion.v2"
                | USER_ATTESTATION
        ) {
            continue;
        }
        let value = decode_cbor_value(signed.payload().ok_or("Verified event payload is absent")?)
            .map_err(|error| error.to_string())?;
        let extensions = map_lookup_map(
            value.as_map().ok_or("Verified event is malformed")?,
            "extensions",
        )
        .map_err(|error| error.to_string())?;
        let details =
            map_lookup_map(extensions, &event.event_type).map_err(|error| error.to_string())?;
        if event.event_type == USER_ATTESTATION {
            let details = CorroboratingAttestation {
                target: map_lookup_bytes(details, "attested_event_hash")
                    .map_err(|error| error.to_string())?,
                signer: map_lookup_text(details, "attestor").map_err(|error| error.to_string())?,
                intent: map_lookup_text(details, "signing_intent")
                    .map_err(|error| error.to_string())?,
                formspec_signature: map_lookup_map(details, "extensions")
                    .ok()
                    .and_then(|extensions| map_lookup_bytes(extensions, "signatureValue").ok()),
            };
            attestations.insert(event.canonical_event_hash.to_vec(), details);
        } else {
            certificates.insert(index, read_certificate_rows(details)?);
        }
    }
    Ok((certificates, attestations))
}

fn read_certificate_rows(
    details: &[(Value, Value)],
) -> Result<Vec<CertificateSigningEvent>, String> {
    let mut rows = map_lookup_array(details, "signing_events")
        .map_err(|error| error.to_string())?
        .iter()
        .map(|hash| {
            Ok(CertificateSigningEvent {
                hash: hash
                    .as_bytes()
                    .ok_or("Certificate signing event hash is malformed")?
                    .clone(),
                receipt: None,
                user_attestation_ref: None,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let extensions = match map_lookup_optional_value(details, "extensions") {
        Some(Value::Map(extensions)) => extensions,
        None | Some(Value::Null) => return Ok(rows),
        Some(_) => return Err("Certificate extensions are malformed".into()),
    };
    let Some(extension) = map_lookup_optional_value(extensions, CERTIFICATE_EVIDENCE) else {
        return Ok(rows);
    };
    let evidence = extension
        .as_array()
        .ok_or("Certificate signing evidence is not an array")?;
    let mut seen = BTreeSet::new();
    for entry in evidence {
        let entry = entry
            .as_map()
            .ok_or("Certificate signing evidence row is malformed")?;
        if entry.iter().any(|(key, _)| {
            !matches!(
                key.as_text(),
                Some(
                    "signing_event_hash" | "verification_receipt" | "user_content_attestation_ref"
                )
            )
        }) {
            return Err("Certificate signing evidence has an unexpected field".into());
        }
        let hash =
            map_lookup_bytes(entry, "signing_event_hash").map_err(|error| error.to_string())?;
        let row = rows
            .iter_mut()
            .find(|row| row.hash == hash)
            .ok_or("Certificate receipt refers to a different signing event")?;
        if !seen.insert(hash) {
            return Err("Certificate contains ambiguous evidence for one signing event".into());
        }
        let receipt =
            map_lookup_bytes(entry, "verification_receipt").map_err(|error| error.to_string())?;
        if receipt.is_empty() {
            return Err("Certificate verification receipt is empty".into());
        }
        row.receipt = Some(receipt);
        row.user_attestation_ref = map_lookup_optional_value(entry, "user_content_attestation_ref")
            .map(|value| {
                value
                    .as_bytes()
                    .filter(|hash| hash.len() == 32)
                    .cloned()
                    .ok_or("Certificate user-content attestation reference is malformed")
            })
            .transpose()?;
    }
    Ok(rows)
}

fn check_certificate_signing_event(
    row: &CertificateSigningEvent,
    acts: &BTreeMap<[u8; 32], CheckedAct<'_>>,
    receipts: &BTreeMap<[u8; 32], Vec<u8>>,
    attestations: &UserAttestations,
    failures: &mut Vec<VerificationFinding>,
) -> bool {
    let Ok(hash) = <[u8; 32]>::try_from(row.hash.as_slice()) else {
        return false;
    };
    let Some(act) = acts.get(&hash) else {
        return false;
    };
    if let Some(reference) = &row.user_attestation_ref {
        let matches = attestations.get(reference).is_some_and(|attestation| {
            attestation.target == row.hash
                && act.signer_id.as_ref() == Some(&attestation.signer)
                && act.intent.as_ref() == Some(&attestation.intent)
                && attestation
                    .formspec_signature
                    .as_deref()
                    .is_some_and(|signature| {
                        !signature.is_empty()
                            && act
                                .original_signature
                                .is_none_or(|original| original == signature)
                    })
        });
        if !matches {
            refuse(
                failures,
                "certificate_user_attestation_mismatch",
                "Certificate user-content attestation does not corroborate this signing event",
                &digest_ref(hash),
            );
            return false;
        }
    }
    let issued_bytes = act
        .receipt
        .issued_bytes
        .as_ref()
        .or(act.receipt.affirmation_bytes.as_ref());
    if issued_bytes.is_some() && issued_bytes != row.receipt.as_ref() {
        refuse(
            failures,
            "certificate_receipt_binding_mismatch",
            "Certificate signing event does not retain the exact issued receipt",
            &digest_ref(hash),
        );
        return false;
    }
    let receipt_required = row.receipt.is_some() || act.receipt.is_required();
    act.verified && (!receipt_required || receipts.contains_key(&hash))
}

#[cfg(test)]
mod corroboration_tests {
    use super::*;

    #[test]
    fn referenced_attestation_must_carry_the_selected_original_signature() {
        let hash = [1; 32];
        let reference = vec![2; 32];
        let original = b"original detached COSE";
        let acts = BTreeMap::from([(
            hash,
            CheckedAct {
                verified: true,
                original_signature: Some(original),
                signer_id: Some("applicant".into()),
                intent: Some("urn:test:agree".into()),
                key_id: None,
                receipt: ReceiptBinding::default(),
            },
        )]);
        let row = CertificateSigningEvent {
            hash: hash.to_vec(),
            receipt: None,
            user_attestation_ref: Some(reference.clone()),
        };
        for (signature, expected) in [
            (Some(original.to_vec()), true),
            (Some(b"different COSE".to_vec()), false),
            (None, false),
        ] {
            let attestations = BTreeMap::from([(
                reference.clone(),
                CorroboratingAttestation {
                    target: hash.to_vec(),
                    signer: "applicant".into(),
                    intent: "urn:test:agree".into(),
                    formspec_signature: signature,
                },
            )]);
            let mut findings = Vec::new();
            assert_eq!(
                check_certificate_signing_event(
                    &row,
                    &acts,
                    &BTreeMap::new(),
                    &attestations,
                    &mut findings
                ),
                expected
            );
            assert_eq!(
                findings.first().map(|finding| finding.code.as_str()),
                (!expected).then_some("certificate_user_attestation_mismatch")
            );
        }
    }
}
