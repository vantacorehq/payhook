# payhook

A small Rust library for authenticating inbound webhooks and scheduling in-memory retries.

## What it provides

- HMAC-SHA256 verification using the audited `hmac` and `sha2` crates.
- Timestamp freshness checks with a 300-second acceptance window and 60-second future-clock allowance.
- A 1 MiB default payload limit and a bounded replay cache (50,000 live nonces per verifier by default).
- Per-verifier nonce replay rejection.
- A bounded in-memory retry queue (10,000 items, 1 MiB per item and 64 MiB aggregate payload budget by default), with exponential delay.

## Security and delivery boundaries

This crate verifies a custom versioned binary message: a domain-separation tag, an unsigned 64-bit big-endian timestamp, then 64-bit big-endian length-prefixed nonce and raw payload. Length-prefixing prevents nonce/payload boundary ambiguity. The HMAC-SHA256 signature is 64 hexadecimal characters. Secrets shorter than 32 bytes and nonces longer than 256 bytes are rejected.

It is **not** Stripe's `Stripe-Signature` header format or a drop-in implementation of any payment provider's webhook protocol.

Replay state and retry items live only in process memory. The replay cache and retry queue have explicit capacity limits; callers receive errors when those limits are reached. They are lost on restart and are not shared between processes. The retry queue does not provide durable delivery, exactly-once processing, idempotency storage, dead-letter persistence, network transport, or audit logging. Applications needing those guarantees must provide durable storage and idempotent handlers.

Use a unique secret per integration, keep it outside source control, compare signatures only through the HMAC verification API, and avoid logging secrets or full sensitive payloads. The verifier zeroizes its owned secret buffer when dropped; callers remain responsible for the original key buffer.

## Install

```toml
[dependencies]
payhook = { git = "https://github.com/vantacorehq/payhook" }
```

## Verify a webhook

```rust
use payhook::{sign, Verifier, Webhook};

let secret = std::env::var("WEBHOOK_SECRET")?.into_bytes();
let payload = br#"{ "event": "payment.succeeded" }"#;
let timestamp = 1_732_000_000_u64;
let nonce = "delivery-unique-id";

// Your sender computes this signature with the same canonical message format.
let signature = sign(&secret, payload, timestamp, nonce);
let webhook = Webhook {
    payload,
    signature: &signature,
    timestamp,
    nonce,
};

let mut verifier = Verifier::new(&secret);
verifier.verify(&webhook)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

In production, the sender should generate the signature. The public `sign` helper is useful for trusted integrations and tests; do not treat possession of an incoming signature as proof until `verify` succeeds.

## In-memory retry queue

```rust
use payhook::{RetryDisposition, RetryQueue};

fn schedule_retry() -> Result<(), Box<dyn std::error::Error>> {
    let mut retries = RetryQueue::new(5);
    retries.enqueue(b"delivery-1".to_vec())?;

    if let Some(payload) = retries.pop_due() {
        // Attempt delivery. On failure, pass the incremented attempt count back:
        match retries.requeue_failed(payload, 0)? {
            RetryDisposition::Enqueued => {},
            RetryDisposition::AttemptsExhausted(payload) => {
                // Hand the returned payload to your dead-letter handler.
                let _ = payload;
            }
        }
    }
    Ok(())
}
```

The queue is intentionally process-local and best-effort. Persist retry state externally if losing queued work during a restart is unacceptable. `enqueue` and `requeue_failed` return `QueueInsertError` when capacity or payload-size limits are exceeded; `into_parts()` recovers the original payload. When attempts are exhausted, `RetryDisposition::AttemptsExhausted(payload)` returns the payload for a dead-letter handler. `requeue_failed(payload, attempts)` drops the item once `attempts >= max_attempts`; otherwise it schedules exponential delays capped at 1024 seconds. Use `RetryQueue::with_limits` to choose item-count and per-item bounds, or `RetryQueue::with_total_limit` to also set the aggregate queued-byte budget.

## Validation

```sh
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## License

MIT
