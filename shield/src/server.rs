use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use pqcrypto_kyber::kyber768::{decapsulate, SecretKey, Ciphertext};
use pqcrypto_traits::kem::{Ciphertext as _, SharedSecret};
use crate::proto::zkpulse_sentinel_server::ZkpulseSentinel;
use crate::proto::{TelemetrySubmission, TelemetryResponse};
use tonic::{Request, Response, Status};

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Mutex;
use serde::{Deserialize, Serialize};

/// A threat event that has been cryptographically verified and mitigated.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThreatAlert {
    pub timestamp:    u64,
    pub pid:          u32,
    pub reason:       String,
    pub action_taken: String,
    pub memory_peak:  u32,
}

/// Aggregated real-time stats exposed via HTTP /api/stats
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SentinelStats {
    pub proofs_verified:    u64,
    pub threats_mitigated:  u64,
}

pub struct SentinelService {
    server_secret_key: SecretKey,
    pub alerts:          Arc<Mutex<Vec<ThreatAlert>>>,
    pub auditor:         Option<Arc<crate::blockchain::BlockchainAuditor>>,
    /// Total number of STARK proofs that passed cryptographic verification
    pub proofs_verified: Arc<AtomicU64>,
    /// Total number of threats that triggered ACTION_KILL_CONTAINER
    pub threats_mitigated: Arc<AtomicU64>,
}

impl SentinelService {
    pub fn new(
        server_secret_key:  SecretKey,
        alerts:             Arc<Mutex<Vec<ThreatAlert>>>,
        auditor:            Option<Arc<crate::blockchain::BlockchainAuditor>>,
        proofs_verified:    Arc<AtomicU64>,
        threats_mitigated:  Arc<AtomicU64>,
    ) -> Self {
        Self {
            server_secret_key,
            alerts,
            auditor,
            proofs_verified,
            threats_mitigated,
        }
    }

    /// Snapshot current stats for the HTTP API
    pub fn stats(&self) -> SentinelStats {
        SentinelStats {
            proofs_verified:   self.proofs_verified.load(Ordering::Relaxed),
            threats_mitigated: self.threats_mitigated.load(Ordering::Relaxed),
        }
    }
}

use prover::TelemetryProofPackage;

#[tonic::async_trait]
impl ZkpulseSentinel for SentinelService {
    async fn submit_telemetry(
        &self,
        request: Request<TelemetrySubmission>,
    ) -> Result<Response<TelemetryResponse>, Status> {
        let submission  = request.into_inner();
        let container_id = submission.container_id.clone();

        // ── Step 1: Reconstruct Kyber768 Ciphertext ───────────────────────────
        let cipher_text = Ciphertext::from_bytes(&submission.encapsulated_key)
            .map_err(|e| Status::invalid_argument(format!("Invalid Kyber768 Ciphertext: {:?}", e)))?;

        // ── Step 2: Decapsulate shared secret ─────────────────────────────────
        let shared_secret = decapsulate(&cipher_text, &self.server_secret_key);

        // ── Step 3: Reconstruct AES-256-GCM cipher from shared secret ─────────
        let cipher = Aes256Gcm::new_from_slice(shared_secret.as_bytes())
            .map_err(|e| Status::internal(format!("AES-256-GCM init error: {:?}", e)))?;
        let nonce = Nonce::from_slice(&submission.nonce);

        // ── Step 4: Decrypt the payload ───────────────────────────────────────
        let decrypted_payload = cipher
            .decrypt(nonce, submission.encrypted_payload.as_ref())
            .map_err(|e| Status::unauthenticated(format!("AES-GCM authentication failed: {:?}", e)))?;

        println!(
            "[SENTINEL] Decrypted telemetry payload: {} bytes from container {}",
            decrypted_payload.len(), container_id
        );

        // ── Step 5: Deserialise the proof package ─────────────────────────────
        let package: TelemetryProofPackage = bincode::deserialize(&decrypted_payload)
            .map_err(|e| Status::invalid_argument(format!(
                "Failed to deserialise TelemetryProofPackage: {}", e
            )))?;

        // ── Step 6: Cryptographically verify the Plonky3 FRI-STARK proof ──────
        //
        // This is the critical security boundary: we reject any telemetry whose
        // STARK proof does not pass the Plonky3 univariate verifier.
        // An attacker forging a high-memory allocation reading cannot bypass this
        // without solving a computationally hard problem over BabyBear + Keccak.
        println!(
            "[SENTINEL] Running Plonky3 FRI-STARK verification (public_values={:?})...",
            package.public_values
        );
        prover::verify_fri_proof(&package.proof_bytes, &package.public_values)
            .map_err(|e| Status::invalid_argument(format!(
                "[ZKPULSE] STARK proof verification REJECTED: {}", e
            )))?;

        // Proof is valid — increment the verified counter
        self.proofs_verified.fetch_add(1, Ordering::Relaxed);

        // ── Step 7: Extract public values cryptographically bound in the proof ─
        if package.public_values.len() < 3 {
            return Err(Status::internal(
                "Proof public_values layout violation: expected [total_events, peak_memory, pid]"
            ));
        }

        let total_events = package.public_values[0];
        let peak_memory  = package.public_values[1];
        // PID is cryptographically extracted from the proof's public inputs —
        // it was committed to by the prover during trace generation and is 
        // verified by Plonky3 as part of the STARK validity check.
        let pid          = package.public_values[2];

        println!("--- ZKPULSE OBSERVABILITY ATTESTATION ---");
        println!("[STARK] Events folded into trace:      {}", total_events);
        println!("[STARK] Peak memory execution bound:   {} bytes", peak_memory);
        println!("[STARK] Verified process identifier:   PID {}", pid);

        // ── Step 8: Heuristic threat engine ───────────────────────────────────
        let mut status_msg = String::from("!! ZKPULSE STARK VERIFIED !! Telemetry verification OK.");
        let mut action     = 0i32; // ACTION_NONE

        if peak_memory > 10_000_000 {
            println!(
                "[ALERT] CATASTROPHIC MEMORY ANOMALY IN CONTAINER {}! \
                 PID {} exceeded 10 MB allocation bound (peak: {} bytes)",
                container_id, pid, peak_memory
            );

            status_msg = format!(
                "THREAT DETECTED: PID {} allocated {} bytes — execution memory constraint violated.",
                pid, peak_memory
            );
            action = 2; // ACTION_KILL_CONTAINER

            let alert = ThreatAlert {
                timestamp:    std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                pid,           // <- real PID from STARK public values
                reason:       status_msg.clone(),
                action_taken: String::from("ACTION_KILL_CONTAINER"),
                memory_peak:  peak_memory,
            };

            {
                let mut guard = self.alerts.lock().await;
                guard.push(alert);
            }
            self.threats_mitigated.fetch_add(1, Ordering::Relaxed);

            // ── Step 9: Broadcast immutable audit event to EVM blockchain ─────
            if let Some(auditor) = &self.auditor {
                println!("[BLOCKCHAIN] Broadcasting STARK mitigation event to EVM node...");

                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(&decrypted_payload);
                let hash_result: [u8; 32] = hasher.finalize().into();

                match auditor
                    .record_threat(
                        container_id.clone(),
                        String::from("ACTION_KILL_CONTAINER"),
                        peak_memory as u64,
                        hash_result,
                    )
                    .await
                {
                    Ok(tx_hash)  => println!("[BLOCKCHAIN] TX confirmed on-chain. Hash: {tx_hash:?}"),
                    Err(e)       => eprintln!("[BLOCKCHAIN] EVM broadcast error: {e:?}"),
                }
            }
        } else {
            println!("[PASS] Memory heuristics within execution bounds for PID {}.", pid);
        }

        Ok(Response::new(TelemetryResponse {
            success:          true,
            message:          status_msg,
            action,
            target_pid:       pid,       // <- real PID
            target_container: container_id,
        }))
    }
}
