use ethers::prelude::*;
use std::sync::Arc;
use std::convert::TryFrom;

abigen!(
    ZkpulseAudit,
    "../artifacts/ZkpulseAudit.abi.json"
);

pub struct BlockchainAuditor {
    contract: ZkpulseAudit<SignerMiddleware<Provider<Http>, LocalWallet>>,
}

impl BlockchainAuditor {
    pub async fn new(rpc_url: &str, private_key: &str, contract_address: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let provider = Provider::<Http>::try_from(rpc_url)?;
        let wallet: LocalWallet = private_key.parse()?;
        let client = SignerMiddleware::new(provider, wallet.with_chain_id(31337u64));
        let client = Arc::new(client);
        let address: Address = contract_address.parse()?;
        
        let contract = ZkpulseAudit::new(address, client);
        Ok(Self { contract })
    }

    pub async fn record_threat(&self, container_id: String, action_taken: String, memory_peak: u64, proof_hash: [u8; 32]) -> Result<H256, Box<dyn std::error::Error + Send + Sync>> {
        let call = self.contract.record_threat(container_id, action_taken, memory_peak.into(), proof_hash);
        let pending_tx = call.send().await?;
        let receipt = pending_tx.await?;
        Ok(receipt.ok_or("Transaction dropped or replaced")?.transaction_hash)
    }
}
