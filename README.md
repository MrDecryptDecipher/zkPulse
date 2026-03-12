# ZkPulse: Verifiable Runtime Security Forensics for the Decentralized Web

- **Architect**: Sandeep Kumar Sahoo
- **Professional Context**: Blockchain Developer (Web3 Security & Threat Forensics)
- **Mission**: To provide the first trustless, post-quantum secure runtime observability layer for decentralized infrastructure.

---

## 1. The Proverbial "Pulse" of Web3 Infrastructure

ZkPulse is a **Security Coprocessor** designed to solve the "Observability Trust Paradox" in decentralized networks. In current Web3 environments, node operators are asked to "be honest," but there is no cryptographically verifiable way to prove that a node is running securely without leaking its private configuration or telemetry data to a central authority.

**ZkPulse bridges this gap by moving from "Don't be Evil" to "Can't be Evil."** It uses Zero-Knowledge STARK proofs to attest to the integrity of a node's execution environment—providing absolute proof of health or violation without compromising privacy.

---

## Architecture Overview

<div style="overflow-x: auto;">

```mermaid
graph TB
    subgraph "Untrusted Environment (The Agent)"
        direction TB
        A[Kernel space: eBPF Probes] -->|RingBuffer| B(Aya Telemetry Stream)
        B -->|Rust Trace Fold| C{Plonky3 STARK Prover}
        C -->|BabyBear FRI Proof| D[PQC Transmission Layer]
    end

    subgraph "Trusted Environment (The Sentinel)"
        direction TB
        D -->|ML-KEM-768 Cipher| E[PQC Handshake / Decrypt]
        E -->|FRI Proof Package| F{Plonky3 STARK Verifier}
        F -->|Verified Mitigation| G[Heuristic Engine]
        G -->|Active Signal| H[Action: Kill PID/Container]
    end

    subgraph "Immutable Ledger"
        G -->|SHA256 STARK Hash| I[ZkpulseAudit.sol]
        I -->|Events| J[Blockchain Forensic Record]
    end

    style C fill:#00ffcc,stroke:#333,stroke-width:2px,color:#000
    style F fill:#00ffcc,stroke:#333,stroke-width:2px,color:#000
    style I fill:#f39c12,stroke:#333,stroke-width:2px,color:#000
    style A fill:#ff3366,stroke:#333,stroke-width:2px,color:#fff
```

</div>

## Deep Technical Data Flow

<div style="overflow-x: auto;">

```mermaid
sequenceDiagram
    participant K as Linux Kernel (eBPF)
    participant P as Plonky3 Prover
    participant T as PQC Tunnel (ML-KEM-768)
    participant S as Sentinel Coprocessor
    participant B as EVM Audit Trail

    K->>P: Stream Trace [PID, Type, Value]
    Note over P: Pad Trace to 1024 Rows
    P->>P: Generate FRI STARK Proof (BabyBear Field)
    P->>T: Encrypt Proof (AES-256-GCM)
    T->>S: Transmit Encapsulated Key + Ciphertext
    Note over S: Decapsulate via Sentinel Secret Key
    S->>S: Plonky3 Univariate Verification
    S->>B: recordThreat(ProofHash, PID, PeakMem)
    B-->>S: Mitigation Event Emitted
```

</div>

## Project Interconnections & Files

<div style="overflow-x: auto;">

```mermaid
graph LR
    subgraph Core[Core Engine]
        P[prover/] --- S[shield/]
        A[zkpulse-agent/] --- P
        N[zkpulse-sentinel/] --- S
    end

    subgraph Telemetry[Kernel Probe]
        E[probe-ebpf/] --- C[probe-common/]
        H[probe/] --- E
    end

    subgraph UI[Observability]
        D[dashboard/] --- N
    end

    subgraph Web3[Blockchain]
        L[contracts/] --- N
    end

    A --- H
```

</div>

## Windows Registry Resilience (Identity Sharing)

```mermaid
graph LR
    subgraph "Registry Storage (Secure)"
        R[HKCU\Software\ZkPulse\NodeIdentity]
    end

    Sentinel -->|Add NodeIdentity| R
    Agent -->|Query NodeIdentity| R
    
    Annotation["Bypasses Windows 'Access Denied' (OS Error 5)<br/>heuristic blocks on shared filesystem binaries."]
    R -.- Annotation
```

## 2. Why ZkPulse? (The Structural Problem)

While the ecosystem has ZK-SNARKs for private transactions and zkVMs for general computation, they are insufficient for **Real-Time Security Forensics**:

- **The Latency Trap**: General-purpose zkVMs (like RISC Zero or SP1) are too slow for real-time mitigation. Generating a proof for a simple memory leak can take seconds or minutes—far too long to stop a data exfiltration attack.
- **The Data Leakage**: Standard monitoring (Prometheus, ELK) requires sending raw logs. For a validator or a privacy-preserving node, these logs are a liability.
- **Quantum Vulnerability**: Traditional TLS/gRPC identity handshakes are vulnerable to "Store Now, Decrypt Later" quantum attacks.

### How ZkPulse Solves This:
ZkPulse utilizes a **Specialized AIR (Algebraic Intermediate Representation)**. Instead of proving an entire CPU's execution, it proves a specific **Telemetry Trace**. This allows for sub-second proof generation and verification, making it fast enough for active runtime mitigation.

---

## 3. Deep Technical Stack & Implementation Data

### **A. Kernel-Native Telemetry (eBPF)**
ZkPulse isn't a surface-level agent; it lives in the Linux kernel via **Aya**.
- **malloc/free UProbes**: High-frequency memory allocation tracking (Used for anomalous heap detection).
- **tcp_sendmsg KProbes**: Kernel-level socket surveillance to track unauthorized payload transmission.
- **block_rq_issue TracePoints**: Surveillance of the Block I/O layer to detect database tampering or unauthorized disk writes.
- **Data Link**: Events are buffered in a **256KB RingBuffer** before being passed to the Prover.

### **B. Zero-Knowledge Proof Layer (Plonky3)**
ZkPulse implements a custom **Univariate STARK** stack optimized for specialized traces:
- **Field**: **BabyBear** (31-bit prime field, `p = 2^31 - 2^27 + 1`), chosen for its extreme efficiency in vector SIMD environments.
- **Hash/Commitment**: **Keccak-256** is used throughout (Merkle MMCS and the Fiat-Shamir transcript), ensuring that ZkPulse proofs are **EVM-Native** and ready for on-chain verification without precompiles.
- **FRI Parameters**: We enforce a **1024-row minimum trace height** and a **4x Blowup factor (log_blowup=2)** to maintain high security (~100-bit conjectured) even for small telemetry bursts.
- **Proof Efficiency**: A typical 5-event burst results in a **~104KB** proof, generated in sub-second intervals.

### **C. Post-Quantum Security Tunnel**
ZkPulse is one of the few security agents implemented with a **PQC-First** mindset:
- **ML-KEM-768 (Kyber)**: Each Agent-Sentinel handshake is secured with 768-bit Post-Quantum Key Encapsulation.
- **Windows Resilience**: To overcome Windows filesystem locks (OS Error 5/32), ZkPulse utilizes the **Windows Registry (`HKCU\Software\ZkPulse`)** for stable identity distribution.
- **AES-256-GCM**: The STARK payload is encrypted using 256-bit AES with keys derived directly from the Kyber shared secret.

### **D. Active Mitigation Engine**
ZkPulse doesn't just "alert"—it is a coprocessor that directs the host:
- **Heuristic Thresholds**: Triggers mitigation if a process exceeds defined bounds (e.g., **>10MB** peak memory allocation verified via STARK).
- **Hard Mitigation**: Executes `taskkill` (Windows) or `docker stop` (Containerized) only after successful cryptographic verification of the proof.

### **E. Immutable Audit Trail (EVM)**
Every threat mitigation event is anchored to the blockchain:
- **Smart Contract**: `ZkpulseAudit.sol` (Solidity ^0.8.20).
- **Data Bound**: Records a hash of the STARK proof, the mitigate PID, and the peak usage metrics.
- **Forensic Integrity**: Provides a permanent, tamper-proof record for Web3 forensics teams.

---

## 4. The Revolution: Why It Matters

ZkPulse is the "Missing Link" in the ZK-Everything roadmap. It enables **Trustless Slasher Integration**:

- **Case 1: Validator Health**: A DAO can now verify that a validator node hasn't been compromised by a rootkit without ever seeing the validator's private data.
- **Case 2: Privacy Chains**: Privacy-centric blockchains can prove they are following local regulations (e.g. anti-malware compliance) while keeping user transactions 100% private.
- **Case 3: Automated Forensics**: Instead of a humand engineer looking at logs, a smart contract can "read" the ZkPulse proof and trigger an automated security response (like pausing a bridge).

---

## 5. Project Trajectory

- **COMPLETED**: Full E2E verification loop. eBPF -> Plonky3 Prover -> PQC Tunnel -> Sentinel -> EVM Audit.
- **COMPLETED**: Resolved all Windows-specific build/lock issues via Registry identity sharing.
- **NEXT**: **Recursive Proof Aggregation**. We are moving towards folding multiple telemetry proofs into a single "Block Attestation."
- **NEXT**: **Dashboard Expansion**. Integrating a deeper forensic explorer to visualize the SHA256 proof hashes directly from the EVM.

---

## Technical Setup

### **Agent (The Prover)**
```powershell
# Bypasses Windows File locks via isolated target and Registry identity
$env:CARGO_TARGET_DIR="C:\ZkPulse\target"
cargo build -p zkpulse-agent
./zkpulse-agent.exe
```

### **Sentinel (The Verifier)**
```powershell
# Launches HTTP API (Axum) and gRPC server (Tonic)
cargo run -p zkpulse-sentinel
```

### **Dashboard (Observability)**
- **UI**: Premium Glassmorphism (Vanilla CSS).
- **Logic**: Real-time polling of Atomic statistical counters (Axum `/api/stats`).

---

*ZkPulse: Built for a decentralized world that demands provable security.*
