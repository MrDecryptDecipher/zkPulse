pub mod air;

use p3_baby_bear::BabyBear;
use p3_field::extension::BinomialExtensionField;
use p3_keccak::Keccak256Hash;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher32};
use p3_merkle_tree::FieldMerkleTreeMmcs;
use p3_commit::ExtensionMmcs;
use p3_fri::{FriConfig, TwoAdicFriPcs};
use p3_dft::Radix2DitParallel;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_uni_stark::{prove, verify, StarkConfig};
use p3_matrix::dense::RowMajorMatrix;
use p3_field::AbstractField;
use probe_common::TelemetryEvent;
use serde::{Deserialize, Serialize};
use anyhow::{anyhow, Context};

// ── Plonky3 Type Configuration ────────────────────────────────────────────────
//
// Stack:
//   Field     → BabyBear (31-bit prime, highly optimised)
//   Challenge → BabyBear^4 (quartic extension for Fiat-Shamir)
//   Hash      → Keccak-256 (SHA-3 family, well-audited, EVM-native)
//   MMCS      → Keccak-256 Merkle tree over BabyBear elements
//   PCS       → FRI (Fast Reed-Solomon IOP) over power-of-two evaluation domain
//   Challenger→ Keccak-256 Fiat-Shamir transcript (SerializingChallenger32)

type Val        = BabyBear;
type Challenge  = BinomialExtensionField<Val, 4>;

/// Byte-level Keccak-256 hash function (output: [u8; 32])
type ByteHash   = Keccak256Hash;

/// Adapts ByteHash to hash BabyBear field elements (each serialised as 4 LE bytes)
type FieldHash  = SerializingHasher32<ByteHash>;

/// Merkle compression function: 2 × 32-byte nodes → 32-byte parent
type MyCompress = CompressionFunctionFromHasher<u8, ByteHash, 2, 32>;

/// Multi-linear Merkle commitment scheme over BabyBear
type ValMmcs    = FieldMerkleTreeMmcs<Val, u8, FieldHash, MyCompress, 32>;

/// Extension-field MMCS for FRI quotient polynomial commitments
type ChalMmcs   = ExtensionMmcs<Val, Challenge, ValMmcs>;

/// Standard power-of-two FFT (Cooley-Tukey DIT, parallelised via rayon)
type Dft        = Radix2DitParallel;

/// FRI-based Polynomial Commitment Scheme
type Pcs        = TwoAdicFriPcs<Val, Dft, ValMmcs, ChalMmcs>;

/// Fiat-Shamir challenger: SerializingChallenger32 wraps a ByteHash to produce
/// BabyBear field element challenges via byte serialisation.
type MyChallenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;

/// Unified STARK configuration
type MyConfig   = StarkConfig<Pcs, Challenge, MyChallenger>;

// ── Public Values Layout ──────────────────────────────────────────────────────
/// index 0 → total events folded into the trace
/// index 1 → peak memory allocation observed (bytes)
/// index 2 → process identifier (PID) from the highest-allocation event
const PUB_TOTAL_EVENTS: usize = 0;
const PUB_PEAK_MEMORY:  usize = 1;
const PUB_PID:          usize = 2;

// ── State & Trace Types ───────────────────────────────────────────────────────

/// Core state computed over the execution trace before proof generation
#[derive(Debug, Clone)]
pub struct TelemetryState {
    pub peak_memory: u64,
    pub total_allocations: u64,
    pub total_frees: u64,
}

impl TelemetryState {
    pub fn new() -> Self {
        Self { peak_memory: 0, total_allocations: 0, total_frees: 0 }
    }

    /// Fold one telemetry event into the running state
    pub fn fold_event(&mut self, event: &TelemetryEvent) {
        match event.event_type {
            1 => {
                self.total_allocations += 1;
                let live = self.total_allocations.saturating_sub(self.total_frees) * event.value;
                if live > self.peak_memory {
                    self.peak_memory = live;
                }
            }
            2 => { self.total_frees += 1; }
            _ => {}
        }
    }
}

/// Execution trace over the BabyBear field
pub struct ExecutionTrace {
    pub trace: RowMajorMatrix<Val>,
}

impl ExecutionTrace {
    pub fn generate_from_events(events: &[TelemetryEvent]) -> Self {
        // Each row: [pid, event_type, value] — 3 columns
        let width  = 3usize;
        // FRI requires power-of-two domain; pad trace height accordingly.
        // We enforce a minimum height of 1024 to avoid PCS domain underflow for FRI security.
        let height = events.len().next_power_of_two().max(1024);

        let mut values = Vec::with_capacity(width * height);
        for event in events {
            values.push(Val::from_canonical_u32(event.pid   as u32));
            values.push(Val::from_canonical_u32(event.event_type as u32));
            values.push(Val::from_canonical_u32(
                // BabyBear is a 31-bit field; truncate large values via reduction
                (event.value & 0x7FFF_FFFF) as u32
            ));
        }
        // Pad remaining rows with zeros (event_type = 0 = Padding sentinel)
        let pad_len = (width * height) - values.len();
        values.extend(std::iter::repeat(Val::zero()).take(pad_len));

        Self { trace: RowMajorMatrix::new(values, width) }
    }
}

// ── Proof Package ─────────────────────────────────────────────────────────────

/// Wire-serialisable package transmitted from Agent → Sentinel over gRPC
#[derive(Serialize, Deserialize)]
pub struct TelemetryProofPackage {
    /// Bincode-serialised `Proof<MyConfig>` — a genuine Plonky3 FRI proof
    pub proof_bytes: Vec<u8>,
    /// Public inputs committed to inside the proof:
    /// [total_events, peak_memory_bytes, pid]
    pub public_values: Vec<u32>,
}

// ── FRI Config ────────────────────────────────────────────────────────────────
fn build_config() -> MyConfig {
    let byte_hash   = ByteHash {};
    let field_hash  = FieldHash::new(byte_hash);
    let compress    = MyCompress::new(byte_hash);
    let val_mmcs    = ValMmcs::new(field_hash, compress);
    let chal_mmcs   = ChalMmcs::new(val_mmcs.clone());

    let fri_config = FriConfig {
        log_blowup:              2,   // 4× blowup rate (more room for FRI domain)
        num_queries:             84,  // matches ~100-bit conjectured security (BabyBear + Keccak)
        proof_of_work_bits:      16,  // ~1ms PoW grinding on proof generation
        mmcs:                    chal_mmcs,
    };

    // log_n: maximum trace height (power-of-two exponent).  Using 20 → 2^20 = 1M rows max.
    // Agent traces are tiny (8–32 rows), so this upper bound is generous.
    let pcs = Pcs::new(20, Dft::default(), val_mmcs, fri_config);
    MyConfig::new(pcs)
}

fn fresh_challenger() -> MyChallenger {
    // SerializingChallenger32::from_hasher(initial_state: Vec<u8>, hasher: H)
    // The hasher H must be the byte-level hash (ByteHash) — the challenger
    // internally wraps it in a HashChallenger for transcript management.
    SerializingChallenger32::from_hasher(vec![], ByteHash {})
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Generate a genuine Plonky3 FRI-STARK proof over the BabyBear field.
///
/// Public values bound inside the proof:
///   [0] total events
///   [1] peak memory usage (bytes, truncated to BabyBear)
///   [2] PID from the highest-allocation event
///
/// Returns a `TelemetryProofPackage` ready for bincode serialisation and
/// encrypted gRPC transmission.
pub fn generate_fri_proof(events: &[TelemetryEvent]) -> anyhow::Result<TelemetryProofPackage> {
    // ── 1. Derive public values from the raw event stream ────────────────────
    let mut peak_mem: u64 = 0;
    let mut peak_pid: u32 = 0;
    for e in events {
        if e.event_type == 1 && e.value > peak_mem {
            peak_mem = e.value;
            peak_pid = e.pid as u32;
        }
    }
    // Clamp to BabyBear's 31-bit range (0x7FFFFFFF)
    let peak_mem_bb = (peak_mem & 0x7FFF_FFFF) as u32;

    let public_values: Vec<u32> = vec![
        events.len() as u32,  // [0] total events folded
        peak_mem_bb,           // [1] peak memory (BabyBear-clamped bytes)
        peak_pid,              // [2] PID of the process with peak allocation
    ];

    // ── 2. Build the execution trace ─────────────────────────────────────────
    let exec_trace = ExecutionTrace::generate_from_events(events);

    // ── 3. Build the STARK config ─────────────────────────────────────────────
    let config = build_config();
    let air    = air::TelemetryAir;

    // ── 4. Encode public values as BabyBear field elements ───────────────────
    let public_inputs: Vec<Val> = public_values
        .iter()
        .map(|&v| Val::from_canonical_u32(v))
        .collect();

    // ── 5. Run the Plonky3 uni-STARK prover ───────────────────────────────────
    let mut challenger = fresh_challenger();
    let proof = prove(
        &config,
        &air,
        &mut challenger,
        exec_trace.trace,
        &public_inputs,
    );

    // ── 6. Serialise the proof to bytes ───────────────────────────────────────
    let proof_bytes = bincode::serialize(&proof)
        .context("Failed to serialise Plonky3 proof")?;

    Ok(TelemetryProofPackage { proof_bytes, public_values })
}

/// Verify a Plonky3 FRI-STARK proof previously generated by `generate_fri_proof`.
///
/// This is called on the **Sentinel** side after receiving a proof package over
/// gRPC.  Returns `Err` if the proof is invalid or the public values do not match.
pub fn verify_fri_proof(
    proof_bytes: &[u8],
    public_values: &[u32],
) -> anyhow::Result<()> {
    use p3_uni_stark::Proof;

    // Deserialise
    let proof: Proof<MyConfig> = bincode::deserialize(proof_bytes)
        .context("Failed to deserialise Plonky3 proof")?;

    let config = build_config();
    let air    = air::TelemetryAir;

    let public_inputs: Vec<Val> = public_values
        .iter()
        .map(|&v| Val::from_canonical_u32(v))
        .collect();

    let mut challenger = fresh_challenger();

    verify(&config, &air, &mut challenger, &proof, &public_inputs)
        .map_err(|e| anyhow!("STARK proof verification failed: {:?}", e))
}
