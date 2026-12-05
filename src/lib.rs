//! payhook — pure Rust webhook engine.
//! HMAC verification, replay protection, retry queue. Uses audited HMAC/SHA-256 crates.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_SEEN_NONCES: usize = 50_000;
const DEFAULT_RETRY_CAPACITY: usize = 10_000;
const DEFAULT_MAX_QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// Incoming webhook.
pub struct Webhook<'a> {
    pub payload: &'a [u8],
    pub signature: &'a str,
    pub timestamp: u64,
    pub nonce: &'a str,
}

/// Verification error.
#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    BadSignature,
    Replay,
    Expired,
    MissingFields,
    EmptySecret,
    WeakSecret,
    PayloadTooLarge,
    ReplayCacheFull,
}

/// HMAC verifier with replay window.
pub struct Verifier {
    secret: Vec<u8>,
    /// seen nonces in current window (nonce → timestamp)
    seen: HashMap<String, u64>,
    window_secs: u64,
    max_payload_bytes: usize,
    max_seen_nonces: usize,
}

impl Verifier {
    pub fn new(secret: &[u8]) -> Self {
        Self::with_limits(
            secret,
            300,
            DEFAULT_MAX_PAYLOAD_BYTES,
            DEFAULT_MAX_SEEN_NONCES,
        )
    }

    /// Configure the freshness window and bounded memory limits.
    pub fn with_limits(
        secret: &[u8],
        window_secs: u64,
        max_payload_bytes: usize,
        max_seen_nonces: usize,
    ) -> Self {
        Self {
            secret: secret.to_vec(),
            seen: HashMap::new(),
            window_secs,
            max_payload_bytes,
            max_seen_nonces,
        }
    }

    pub fn verify(&mut self, wh: &Webhook) -> Result<(), VerifyError> {
        if self.secret.is_empty() {
            return Err(VerifyError::EmptySecret);
        }
        if self.secret.len() < 32 {
            return Err(VerifyError::WeakSecret);
        }
        if wh.nonce.is_empty()
            || wh.signature.is_empty()
            || wh.nonce.len() > 256
            || !wh
                .nonce
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(VerifyError::MissingFields);
        }
        if wh.payload.len() > self.max_payload_bytes {
            return Err(VerifyError::PayloadTooLarge);
        }
        let now = now_secs();
        if wh.timestamp.saturating_add(self.window_secs) < now
            || wh.timestamp > now.saturating_add(60)
        {
            return Err(VerifyError::Expired);
        }

        let signed = signed_message(wh.payload, wh.timestamp, wh.nonce);
        let expected = match decode_hex(wh.signature) {
            Some(value) => value,
            None => return Err(VerifyError::BadSignature),
        };
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.secret).map_err(|_| VerifyError::EmptySecret)?;
        mac.update(&signed);
        if mac.verify_slice(&expected).is_err() {
            return Err(VerifyError::BadSignature);
        }

        // Only authenticated requests pay the O(n) replay-cache collection
        // cost. Invalid traffic must not be able to force a full cache scan.
        self.gc(now);

        // Check replay state only after authentication; otherwise an invalid
        // request can probe whether a nonce has already been used.
        if self.seen.contains_key(wh.nonce) {
            return Err(VerifyError::Replay);
        }

        // Only authenticated deliveries consume replay-cache capacity.
        if self.seen.len() >= self.max_seen_nonces {
            return Err(VerifyError::ReplayCacheFull);
        }
        self.seen.insert(wh.nonce.to_string(), wh.timestamp);

        Ok(())
    }

    fn gc(&mut self, now: u64) {
        self.seen
            .retain(|_, ts| ts.saturating_add(self.window_secs) >= now);
    }
}

impl Drop for Verifier {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Simple retry queue.
pub struct RetryQueue {
    items: VecDeque<RetryItem>,
    max_attempts: u32,
    capacity: usize,
    max_payload_bytes: usize,
    max_total_bytes: usize,
    queued_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    Full,
    PayloadTooLarge,
    ByteCapacityExceeded,
}

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Full => "retry queue item capacity reached",
            Self::PayloadTooLarge => "retry payload exceeds the per-item limit",
            Self::ByteCapacityExceeded => "retry queue byte budget reached",
        })
    }
}

impl std::error::Error for QueueError {}

#[derive(PartialEq, Eq)]
pub struct QueueInsertError {
    reason: QueueError,
    payload: Vec<u8>,
}

impl QueueInsertError {
    pub fn reason(&self) -> QueueError {
        self.reason
    }

    pub fn payload_len(&self) -> usize {
        self.payload.len()
    }

    pub fn into_parts(self) -> (QueueError, Vec<u8>) {
        (self.reason, self.payload)
    }
}

impl std::fmt::Debug for QueueInsertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueueInsertError")
            .field("reason", &self.reason)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl std::fmt::Display for QueueInsertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.reason, f)
    }
}

impl std::error::Error for QueueInsertError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryDisposition {
    Enqueued,
    AttemptsExhausted(Vec<u8>),
}

struct RetryItem {
    payload: Vec<u8>,
    next_at: u64,
}

impl RetryQueue {
    pub fn new(max_attempts: u32) -> Self {
        Self::with_limits(
            max_attempts,
            DEFAULT_RETRY_CAPACITY,
            DEFAULT_MAX_PAYLOAD_BYTES,
        )
    }

    /// Construct a queue with explicit item-count and payload-size bounds.
    pub fn with_limits(max_attempts: u32, capacity: usize, max_payload_bytes: usize) -> Self {
        Self::with_total_limit(
            max_attempts,
            capacity,
            max_payload_bytes,
            DEFAULT_MAX_QUEUE_BYTES,
        )
    }

    /// Configure both per-item and aggregate queued payload memory limits.
    pub fn with_total_limit(
        max_attempts: u32,
        capacity: usize,
        max_payload_bytes: usize,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            items: VecDeque::new(),
            max_attempts,
            capacity,
            max_payload_bytes,
            max_total_bytes,
            queued_bytes: 0,
        }
    }

    pub fn enqueue(&mut self, payload: Vec<u8>) -> Result<(), QueueInsertError> {
        self.push(payload, now_secs())
    }

    fn push(&mut self, payload: Vec<u8>, next_at: u64) -> Result<(), QueueInsertError> {
        if payload.len() > self.max_payload_bytes {
            return Err(QueueInsertError {
                reason: QueueError::PayloadTooLarge,
                payload,
            });
        }
        if self.items.len() >= self.capacity {
            return Err(QueueInsertError {
                reason: QueueError::Full,
                payload,
            });
        }
        // Account for retained allocation, not only logical payload length:
        // callers can pass a short Vec with a very large reserved capacity.
        let retained_bytes = payload.capacity();
        let new_total = match self.queued_bytes.checked_add(retained_bytes) {
            Some(total) => total,
            None => {
                return Err(QueueInsertError {
                    reason: QueueError::ByteCapacityExceeded,
                    payload,
                })
            }
        };
        if new_total > self.max_total_bytes {
            return Err(QueueInsertError {
                reason: QueueError::ByteCapacityExceeded,
                payload,
            });
        }
        self.items.push_back(RetryItem { payload, next_at });
        self.queued_bytes = new_total;
        Ok(())
    }

    /// Pop items that are due. Caller decides success/failure.
    pub fn pop_due(&mut self) -> Option<Vec<u8>> {
        let now = now_secs();
        let due = self.items.iter().position(|item| item.next_at <= now)?;
        let item = self.items.remove(due)?;
        self.queued_bytes = self.queued_bytes.saturating_sub(item.payload.capacity());
        Some(item.payload)
    }

    pub fn requeue_failed(
        &mut self,
        payload: Vec<u8>,
        attempts: u32,
    ) -> Result<RetryDisposition, QueueInsertError> {
        if attempts >= self.max_attempts {
            return Ok(RetryDisposition::AttemptsExhausted(payload));
        }
        let delay = 1u64 << attempts.min(10);
        self.push(payload, now_secs().saturating_add(delay))?;
        Ok(RetryDisposition::Enqueued)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn remaining_capacity(&self) -> usize {
        self.capacity.saturating_sub(self.items.len())
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    pub fn remaining_byte_capacity(&self) -> usize {
        self.max_total_bytes.saturating_sub(self.queued_bytes)
    }

    /// Number of queued retries, including delayed items.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Canonical message format: timestamp + '.' + nonce + '.' + raw payload.
fn signed_message(payload: &[u8], timestamp: u64, nonce: &str) -> Vec<u8> {
    let mut message = Vec::with_capacity(40 + nonce.len() + payload.len());
    message.extend_from_slice(b"payhook-webhook-v1\0");
    message.extend_from_slice(&timestamp.to_be_bytes());
    message.extend_from_slice(&(nonce.len() as u64).to_be_bytes());
    message.extend_from_slice(nonce.as_bytes());
    message.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    message.extend_from_slice(payload);
    message
}

/// Generate a lowercase hexadecimal HMAC-SHA256 signature for integrations/tests.
pub fn sign(secret: &[u8], payload: &[u8], timestamp: u64, nonce: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(&signed_message(payload, timestamp, nonce));
    let bytes = mac.finalize().into_bytes();
    let mut output = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    if input.len() != 64 || !input.is_ascii() {
        return None;
    }
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(32);
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for pair in pairs {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        output.push(((high << 4) | low) as u8);
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_encoding_separates_nonce_from_payload() {
        let secret = b"testsecret0123456789abcdef01234567";
        let ts = now_secs();
        let signature = sign(secret, b"c", ts, "a.b");
        let mut verifier = Verifier::new(secret);
        let substituted = Webhook {
            payload: b"b.c",
            signature: &signature,
            timestamp: ts,
            nonce: "a",
        };
        assert_eq!(
            verifier.verify(&substituted),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn rejects_short_secrets_and_oversized_nonces() {
        let payload = b"body";
        let ts = now_secs();
        let nonce = "n";
        let signature = sign(b"short", payload, ts, nonce);
        let mut weak = Verifier::new(b"short");
        assert_eq!(
            weak.verify(&Webhook {
                payload,
                signature: &signature,
                timestamp: ts,
                nonce
            }),
            Err(VerifyError::WeakSecret)
        );

        let secret = b"testsecret0123456789abcdef01234567";
        let signature = sign(secret, payload, ts, &"n".repeat(257));
        let mut verifier = Verifier::new(secret);
        assert_eq!(
            verifier.verify(&Webhook {
                payload,
                signature: &signature,
                timestamp: ts,
                nonce: &"n".repeat(257)
            }),
            Err(VerifyError::MissingFields)
        );
    }

    #[test]
    fn good_signature() {
        let secret = b"testsecret0123456789abcdef01234567";
        let mut v = Verifier::new(secret);
        let payload = b"{\"event\":\"payment.succeeded\"}";
        let ts = now_secs();
        let nonce = "n-123";
        let sig = sign(secret, payload, ts, nonce);

        let wh = Webhook {
            payload,
            signature: &sig,
            timestamp: ts,
            nonce,
        };
        assert!(v.verify(&wh).is_ok());
    }

    #[test]
    fn replay_rejected() {
        let secret = b"testsecret0123456789abcdef01234567";
        let mut v = Verifier::new(secret);
        let payload = b"body";
        let ts = now_secs();
        let nonce = "n-replay";
        let sig = sign(secret, payload, ts, nonce);

        let wh = Webhook {
            payload,
            signature: &sig,
            timestamp: ts,
            nonce,
        };
        assert!(v.verify(&wh).is_ok());

        let invalid = Webhook {
            payload,
            signature: &"0".repeat(64),
            timestamp: ts,
            nonce,
        };
        assert_eq!(v.verify(&invalid), Err(VerifyError::BadSignature));
        assert_eq!(v.verify(&wh), Err(VerifyError::Replay));
    }
    #[test]
    fn rejects_modified_payload_and_malformed_signature() {
        let secret = b"testsecret0123456789abcdef01234567";
        let ts = now_secs();
        let nonce = "n-integrity";
        let sig = sign(secret, b"original", ts, nonce);
        let mut verifier = Verifier::new(secret);
        let changed = Webhook {
            payload: b"modified",
            signature: &sig,
            timestamp: ts,
            nonce,
        };
        assert_eq!(verifier.verify(&changed), Err(VerifyError::BadSignature));

        let malformed = Webhook {
            payload: b"original",
            signature: "xyz",
            timestamp: ts,
            nonce,
        };
        assert_eq!(verifier.verify(&malformed), Err(VerifyError::BadSignature));
    }

    #[test]
    fn signatures_match_hmac_sha256_known_vector() {
        // RFC 4231 test case 1, using the library's canonical message is
        // covered by a direct primitive vector through HMAC-SHA256.
        let mut mac = Hmac::<Sha256>::new_from_slice(&[0x0b; 20]).unwrap();
        mac.update(b"Hi There");
        let got = mac.finalize().into_bytes();
        let expected =
            decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7").unwrap();
        assert_eq!(&got[..], &expected[..]);
    }

    #[test]
    fn empty_secret_is_rejected() {
        let mut verifier = Verifier::new(b"");
        let payload = b"body";
        let ts = now_secs();
        let nonce = "n-empty";
        let sig = sign(b"", payload, ts, nonce);
        let webhook = Webhook {
            payload,
            signature: &sig,
            timestamp: ts,
            nonce,
        };
        assert_eq!(verifier.verify(&webhook), Err(VerifyError::EmptySecret));
    }
    #[test]
    fn rejects_oversized_payload_before_hmac_work() {
        let secret = b"testsecret0123456789abcdef01234567";
        let payload = b"12345";
        let timestamp = now_secs();
        let nonce = "n-size";
        let signature = sign(secret, payload, timestamp, nonce);
        let mut verifier = Verifier::with_limits(secret, 300, 4, 10);
        assert_eq!(
            verifier.verify(&Webhook {
                payload,
                signature: &signature,
                timestamp,
                nonce,
            }),
            Err(VerifyError::PayloadTooLarge)
        );
    }

    #[test]
    fn invalid_signatures_do_not_trigger_replay_cache_collection() {
        let secret = b"testsecret0123456789abcdef01234567";
        let now = now_secs();
        let mut verifier = Verifier::new(secret);
        verifier
            .seen
            .insert("expired".to_owned(), now.saturating_sub(301));

        let invalid = Webhook {
            payload: b"body",
            signature: &"0".repeat(64),
            timestamp: now,
            nonce: "invalid",
        };
        assert_eq!(verifier.verify(&invalid), Err(VerifyError::BadSignature));
        assert!(verifier.seen.contains_key("expired"));

        let nonce = "valid";
        let signature = sign(secret, b"body", now, nonce);
        assert!(verifier
            .verify(&Webhook {
                payload: b"body",
                signature: &signature,
                timestamp: now,
                nonce,
            })
            .is_ok());
        assert!(!verifier.seen.contains_key("expired"));
    }

    #[test]
    fn replay_cache_has_a_hard_capacity() {
        let secret = b"testsecret0123456789abcdef01234567";
        let timestamp = now_secs();
        let mut verifier = Verifier::with_limits(secret, 300, 1024, 1);

        let first_nonce = "first";
        let first_signature = sign(secret, b"one", timestamp, first_nonce);
        assert!(verifier
            .verify(&Webhook {
                payload: b"one",
                signature: &first_signature,
                timestamp,
                nonce: first_nonce,
            })
            .is_ok());

        let second_nonce = "second";
        let second_signature = sign(secret, b"two", timestamp, second_nonce);
        assert_eq!(
            verifier.verify(&Webhook {
                payload: b"two",
                signature: &second_signature,
                timestamp,
                nonce: second_nonce,
            }),
            Err(VerifyError::ReplayCacheFull)
        );
    }

    #[test]
    fn retry_queue_enforces_capacity_and_payload_bounds() {
        let mut queue = RetryQueue::with_limits(3, 1, 4);
        assert_eq!(queue.enqueue(b"one".to_vec()), Ok(()));
        assert_eq!(queue.remaining_capacity(), 0);
        let full = queue.enqueue(b"two".to_vec()).unwrap_err();
        assert_eq!(full.reason(), QueueError::Full);
        assert_eq!(full.into_parts().1, b"two".to_vec());
        let oversized = queue.enqueue(b"large".to_vec()).unwrap_err();
        assert_eq!(oversized.reason(), QueueError::PayloadTooLarge);
        assert_eq!(oversized.into_parts().1, b"large".to_vec());
        assert_eq!(queue.pop_due(), Some(b"one".to_vec()));
        assert_eq!(queue.remaining_capacity(), 1);
    }

    #[test]
    fn retry_limit_drops_without_requeueing() {
        let mut queue = RetryQueue::with_limits(1, 2, 16);
        assert_eq!(
            queue.requeue_failed(b"done".to_vec(), 1),
            Ok(RetryDisposition::AttemptsExhausted(b"done".to_vec()))
        );
        assert!(queue.is_empty());
        assert_eq!(
            queue.requeue_failed(b"retry".to_vec(), 0),
            Ok(RetryDisposition::Enqueued)
        );
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn replay_cache_rejects_invalid_nonce_characters() {
        let secret = b"testsecret0123456789abcdef01234567";
        let timestamp = now_secs();
        let nonce = "bad/nonce";
        let signature = sign(secret, b"body", timestamp, nonce);
        let mut verifier = Verifier::new(secret);
        assert_eq!(
            verifier.verify(&Webhook {
                payload: b"body",
                signature: &signature,
                timestamp,
                nonce,
            }),
            Err(VerifyError::MissingFields)
        );
    }

    #[test]
    fn retry_queue_accounts_for_vec_capacity_not_only_length() {
        let mut queue = RetryQueue::with_total_limit(3, 10, 8, 8);
        let mut payload = Vec::with_capacity(16);
        payload.push(b'x');
        let error = queue.enqueue(payload).unwrap_err();
        assert_eq!(error.reason(), QueueError::ByteCapacityExceeded);
        assert_eq!(error.payload_len(), 1);
        assert_eq!(queue.queued_bytes(), 0);
    }

    #[test]
    fn retry_queue_enforces_aggregate_byte_budget() {
        let mut queue = RetryQueue::with_total_limit(3, 10, 8, 5);
        assert_eq!(queue.enqueue(b"1234".to_vec()), Ok(()));
        assert_eq!(queue.queued_bytes(), 4);
        let error = queue.enqueue(b"56".to_vec()).unwrap_err();
        assert_eq!(error.reason(), QueueError::ByteCapacityExceeded);
        assert_eq!(error.into_parts().1, b"56".to_vec());
        assert_eq!(queue.remaining_byte_capacity(), 1);
        assert_eq!(queue.pop_due(), Some(b"1234".to_vec()));
        assert_eq!(queue.queued_bytes(), 0);
    }
}
