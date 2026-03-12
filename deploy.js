import { ethers } from "ethers";
import fs from "fs";

async function main() {
    const provider = new ethers.JsonRpcProvider("http://127.0.0.1:8545");
    
    // Hardhat default account #0
    const privateKey = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const wallet = new ethers.Wallet(privateKey, provider);

    console.log("Deploying contract with account:", wallet.address);

    const artifactJson = fs.readFileSync("./artifacts/ZkpulseAudit.json", "utf8");
    const artifact = JSON.parse(artifactJson);

    const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, wallet);
    const contract = await factory.deploy();
    
    await contract.waitForDeployment();
    const address = await contract.getAddress();

    console.log("ZkpulseAudit deployed to:", address);
    
    // Save address locally for the Sentinel rust program
    fs.writeFileSync("contract_address.txt", address);
}

main().catch(console.error);
