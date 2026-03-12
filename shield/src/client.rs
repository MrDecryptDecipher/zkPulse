use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use pqcrypto_kyber::kyber768::{encapsulate, PublicKey, Ciphertext};
use pqcrypto_traits::kem::{Ciphertext as _, SharedSecret};
use crate::proto::zkpulse_sentinel_client::ZkpulseSentinelClient;
use crate::proto::{TelemetrySubmission, TelemetryResponse};
use tonic::transport::Channel;
use rand::RngCore;

pub struct ShieldClient {
    client: ZkpulseSentinelClient<Channel>,
    server_public_key: PublicKey,
}

impl ShieldClient {
    pub async fn new(
        endpoint: String,
        server_public_key: PublicKey,
    ) -> Result<Self, anyhow::Error> {
        let client = ZkpulseSentinelClient::connect(endpoint).await?;
        Ok(Self {
            client,
            server_public_key,
        })
    }

    pub async fn secure_transmit_proof(
        &mut self,
        proof_payload: &[u8],
        container_id: String,
    ) -> Result<TelemetryResponse, anyhow::Error> {
        // 1. Encapsulate symmetric key using server's Kyber768 ML-KEM public key
        let (shared_secret, cipher_text) = encapsulate(&self.server_public_key);

        // 2. Encrypt the proof payload using AES-256-GCM
        // Kyber768 shared secret is 32 bytes, which is perfectly sized for AES-256
        let cipher = Aes256Gcm::new_from_slice(shared_secret.as_bytes())
            .map_err(|e| anyhow::anyhow!("AES Init error: {:?}", e))?;

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes); // 96-bits

        let encrypted_payload = cipher
            .encrypt(nonce, proof_payload)
            .map_err(|e| anyhow::anyhow!("Encryption failed: {:?}", e))?;

        // 3. Assemble and transmit the protobuf
        let submission = TelemetrySubmission {
            encapsulated_key: cipher_text.as_bytes().to_vec(),
            nonce: nonce_bytes.to_vec(),
            encrypted_payload,
            container_id,
        };

        let request = tonic::Request::new(submission);
        let response = self.client.submit_telemetry(request).await?;

        Ok(response.into_inner())
    }
}
