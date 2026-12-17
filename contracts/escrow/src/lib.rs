#![no_std]

//! # Escrow Contract
//!
//! A Soroban escrow contract that holds funds between a creator (depositor) and a
//! beneficiary until the escrow is released, cancelled, or expired.
//!
//! ## State machine
//!
//! ```text
//!   (none) --create--> Created --release--> Released (terminal)
//!                           |
//!                       cancel|--- expire (after deadline)
//!                           |         |
//!                        Cancelled  Expired
//!                            (terminal)  (terminal)
//! ```
//!
//! - **Created**  — funds held in contract, waiting for release.
//! - **Released** — funds paid out to beneficiary. Terminal.
//! - **Cancelled**— funds returned to creator. Terminal.
//! - **Expired**  — deadline passed; funds returned to creator. Terminal.
//!
//! ## Partial release
//!
//! [`EscrowContract::release`] accepts an explicit `amount` and supports
//! partial releases. Each successful release transfers `amount` to the
//! beneficiary and decrements the escrow's remaining balance. The escrow only
//! transitions to `Released` once the remaining balance reaches zero; until
//! then it stays `Funded` and further releases are permitted. Release amounts
//! that are zero or negative fail with [`Error::InvalidAmount`], and amounts
//! greater than the remaining balance fail with [`Error::AmountExceedsRemaining`].
//! No state is mutated on a rejected release.
//!
//! ## Token transfers
//!
//! Funds are moved with the Soroban token interface (`token::Client`).
//! `fund` pulls `amount` from the funder into the contract, and `release`,
//! `cancel`, `expire`, and `resolve_dispute` push funds out of the contract.
//! Every transfer is checked for its boolean return value: a `false` return
//! (or a token panic) is treated as an atomic failure and the escrow state is
//! left unchanged. Transfers are performed before any storage write so a
//! failed transfer never leaves partially-updated state.
//!
//! ## Disputes
//!
//! A funded escrow may be moved into a `Disputed` state by the creator or the
//! beneficiary. While disputed, `release`, `cancel`, and `expire` are blocked.
//! The dispute is resolved by the designated arbiter (or, when no arbiter is
//! set, by the creator) via [`EscrowContract::resolve_dispute`], which either
//! releases the remaining balance to the beneficiary or refunds it to the
//! creator. Dispute records are stored under a versioned key so future schema
//! changes remain upgrade-compatible.
//!
//! ## Authorization
//!
//! * `create` - requires `creator` auth.
//! * `cancel` - requires `creator` auth; only valid in `Created`.
//! * `fund` - requires `funder` auth.
//! * `release` - requires `creator` auth; only valid in `Funded`.
//! * `extend_deadline` - requires `creator` auth; only valid in `Funded`.
//! * `open_dispute` - requires `creator` or `beneficiary` auth; only valid in `Funded`.
//! * `resolve_dispute` - requires arbiter (or creator) auth; only valid in `Disputed`.
//! * `get` - read-only, no auth.
//!
//! ## Events
//!
//! Every lifecycle event is published with topics `(name, EVENT_VERSION)` and
//! data `(id, amount)`. Names are `created`, `funded`, `released`, and `refund`
//! (emitted on cancellation). For `released`, `amount` is the amount released
//! in that call (not the cumulative total). Consumers should key off
//! `EVENT_VERSION` to decode payloads. Dispute lifecycle events are
//! `dispute_opened` and `dispute_resolved`.

use soroban_sdk::{contract, contracterror, contractimpl, contracttype, token, Address, Env, String, Symbol};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum byte length of escrow metadata. Metadata longer than this is
/// rejected with [`EscrowError::MetadataTooLong`] before any storage write.
pub const MAX_METADATA_LEN: u32 = 128;

/// Maximum number of times a single escrow deadline may be extended.
pub const MAX_EXTENSIONS: u32 = 3;

/// Maximum duration (in ledger seconds) of a single deadline extension.
pub const MAX_EXTENSION_DURATION: u64 = 30 * 24 * 60 * 60; // 30 days

/// Schema version emitted with every lifecycle event.
pub const EVENT_VERSION: u32 = 1;

/// Schema version for the dispute record. Bumped only on breaking changes so
/// existing dispute entries remain readable across upgrades.
pub const DISPUTE_SCHEMA_VERSION: u32 = 1;

/// TTL threshold (ledgers) below which a persistent entry is renewed on read.
pub const ESCROW_TTL_THRESHOLD: u32 = 100;

/// TTL extension (ledgers) applied on renewal.
pub const ESCROW_TTL_EXTEND_TO: u32 = 1000;

// ---------------------------------------------------------------------------
// Storage keys
// ---------------------------------------------------------------------------

/// Deterministic storage keys for the escrow contract.
#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    /// Single escrow record stored in persistent storage.
    Escrow(),
    /// Dispute record, keyed by schema version for upgrade compatibility.
    Dispute(u32),
}

// ---------------------------------------------------------------------------
// Escrow state and record types
// ---------------------------------------------------------------------------

/// Lifecycle states for an escrow.
#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowState {
    Created,
    Funded,
    Released,
    Cancelled,
    Expired,
    Disputed,
}

/// Persisted escrow record.
///
/// `remaining` tracks the balance still held by the escrow. It starts equal to
/// `amount` and is decremented by each partial release; the escrow transitions
/// to `Released` only when `remaining` reaches zero.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Escrow {
    pub creator: Address,
    pub beneficiary: Address,
    pub asset: Address,
    pub amount: i128,
    pub remaining: i128,
    pub state: EscrowState,
    pub deadline: u32,
    pub extension_count: u32,
    pub metadata: String,
}

/// Persisted dispute record.
///
/// `opened_by` records the party that opened the dispute (creator or
/// beneficiary). `arbiter` is the optional designated resolver; when `None`
/// the creator resolves. `resolved` guards against replay of resolution.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dispute {
    pub schema_version: u32,
    pub opened_by: Address,
    pub arbiter: Option<Address>,
    pub resolved: bool,
    pub release_to_beneficiary: bool,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Error codes returned by the escrow contract.
#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum EscrowError {
    NotInitialized = 1,
    Unauthorized = 2,
    EscrowNotFound = 3,
    InvalidState = 4,
    AlreadyCancelled = 5,
    ExtensionLimitReached = 6,
    InvalidExtension = 7,
    DeadlineOverflow = 8,
    AmountExceedsRemaining = 9,
    AlreadyInitialized = 10,
    DisputeAlreadyOpen = 11,
    DisputeNotOpen = 12,
    DisputeAlreadyResolved = 13,
    InvalidAmount = 14,
    AssetMismatch = 15,
    MetadataTooLong = 16,
    InvalidMetadata = 17,
    NotCreated = 18,
    ExtensionTooLong = 19,
    TooManyExtensions = 20,
    NotExpired = 21,
    TransferFailed = 22,
}

// ---------------------------------------------------------------------------
// Metadata character policy
// ---------------------------------------------------------------------------

/// Returns `true` when every byte in `metadata` is a printable ASCII character
/// (`0x20`–`0x7E`). Empty metadata is always accepted.
fn is_supported_metadata(metadata: &String) -> bool {
    let len = metadata.len();
    if len == 0 {
        return true;
    }
    let mut buf: [u8; 128] = [0u8; 128];
    metadata.copy_into_slice(&mut buf[..len as usize]);
    buf[..len as usize]
        .iter()
        .all(|b| (0x20..=0x7E).contains(b))
}

// ---------------------------------------------------------------------------
// Token transfer helpers
// ---------------------------------------------------------------------------

/// Move `amount` of `asset` from `from` to `to` using the Soroban token
/// interface.
///
/// The token client's `transfer` returns a `bool`; a `false` return is treated
/// as a failed transfer and mapped to [`EscrowError::TransferFailed`]. Because
/// this helper is always invoked before any storage mutation, a failed
/// transfer leaves escrow state unchanged.
fn transfer_asset(env: &Env, asset: &Address, from: &Address, to: &Address, amount: i128) -> Result<(), EscrowError> {
    let client = token::Client::new(env, asset);
    if !client.transfer(from, to, &amount) {
        return Err(EscrowError::TransferFailed);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Event emission
// ---------------------------------------------------------------------------

/// Emit a versioned lifecycle event.
///
/// Topics: `(EVENT_VERSION, event_name, actor_address)`.
/// Data:   `(amount, state)`.
fn emit_lifecycle_event(
    env: &Env,
    name: Symbol,
    actor: &Address,
    amount: i128,
    state: EscrowState,
) {
    env.events().publish

/* … truncated 5826 chars — edit only what you need near the top … */
