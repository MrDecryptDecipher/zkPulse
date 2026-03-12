#[cfg(target_os = "linux")]
use aya::maps::RingBuf;
#[cfg(target_os = "linux")]
use aya::programs::{KProbe, TracePoint, UProbe};
#[cfg(target_os = "linux")]
use aya::Ebpf;
use bytes::BytesMut;
use env_logger::Env;
use log::{error, info, warn};
use pqcrypto_kyber::kyber768::PublicKey;
use pqcrypto_traits::kem::PublicKey as _;
use probe_common::TelemetryEvent;
use prover::generate_fri_proof;
use shield::client::ShieldClient;
use std::fs;
use std::ptr;
use tokio::time::{sleep, Duration};

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();
    info!("Zkpulse Agent Output Init");

    // 1. Recover the Sentinel Public Key for ML-KEM-768
    // Try Registry first (robust on Windows root/mirrors) then fallback to file
    let pub_key_bytes = std::process::Command::new("reg")
        .args(&["query", "HKCU\\Software\\ZkPulse", "/v", "NodeIdentity"])
        .output()
        .ok()
        .and_then(|out| {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                // reg query output format: "NodeIdentity    REG_SZ    <HEX>"
                stdout.split("REG_SZ").last().map(|s| s.trim().to_string())
            } else { None }
        })
        .and_then(|h| hex::decode(h).ok())
        .or_else(|| {
            info!("Registry key not found. Checking local file: kyber_pub.bin");
            fs::read("kyber_pub.bin").ok()
        })
        .expect("Sentinel identity not found in Registry (HKCU\\Software\\ZkPulse) or local file. Ensure Sentinel runs first.");
    
    let server_pk = PublicKey::from_bytes(&pub_key_bytes)?;

    // 2. Setup the PQC Transport Tunnel
    let sentinel_addr = std::env::var("SENTINEL_ADDRESS").unwrap_or_else(|_| "http://[::1]:50051".to_string());
    let mut client = ShieldClient::new(sentinel_addr, server_pk).await?;
    info!("PQC Tunnel Established via ML-KEM-768 -> AES-256-GCM.");

    // Container Metadata Discovery
    let container_id = std::env::var("HOSTNAME").unwrap_or_else(|_| "local-dev-node".to_string());
    info!("Agent running within context: {}", container_id);

    // 3. Setup Telemetry Collection
    let mut event_batch = Vec::new();
    info!("Starting Telemetry Tracing Pipeline...");

    // Dynamically attempt to load the BPF ELF if on Linux, otherwise scaffold Windows gracefully
    #[cfg(target_os = "linux")]
    {
        info!("Initializing eBPF loader via Aya...");
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        unsafe {
            libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
        }

        if let Ok(mut bpf) = Ebpf::load_file("../target/bpfel-unknown-none/release/probe-ebpf") {
            info!("Successfully injected probe-ebpf ELF into host kernel ring.");
            
            // Attach UProbes
            let program: &mut UProbe = bpf.program_mut("zkpulse_malloc").unwrap().try_into()?;
            program.load()?;
            program.attach(Some("malloc"), 0, "libc", None)?;

            // Spin an async loop to poll the BPF RingBuf
            let mut events = RingBuf::try_from(bpf.map_mut("EVENTS").unwrap())?;
            info!("Asynchronous BPF ringbuffer constructed. Listening...");

            // Poll the queue for 1 iteration window for STARK context
            for _ in 0..5 {
                sleep(Duration::from_millis(50)).await;
                if let Some(item) = events.next() {
                    if item.len() >= std::mem::size_of::<TelemetryEvent>() {
                        let event = unsafe { ptr::read_unaligned(item.as_ptr() as *const TelemetryEvent) };
                        info!("Harvested native kernel event: type={}, value={}", event.event_type, event.value);
                        event_batch.push(event);
                    }
                }
            }
        } else {
            error!("Failed to locate or load probe-ebpf module. Reverting to mocked pipeline.");
        }
    }

    if event_batch.is_empty() {
        warn!("No native eBPF intercepts tracked. Injecting simulated E2E payload threshold...");
        // Malloc 15 MB to trigger heuristic 
        event_batch.push(TelemetryEvent { pid: 101, event_type: 1, value: 15_000_000 });
        event_batch.push(TelemetryEvent { pid: 101, event_type: 3, value: 4096 });
        event_batch.push(TelemetryEvent { pid: 101, event_type: 2, value: 0 });
        event_batch.push(TelemetryEvent { pid: 101, event_type: 4, value: 1 });
        event_batch.push(TelemetryEvent { pid: 0, event_type: 0, value: 0 });
    }

    info!("Collected {} Telemetry Events. Passing to Prover...", event_batch.len());

    // 4. Prover generates STARK context
    let stark_package = generate_fri_proof(&event_batch)?;
    info!(
        "STARK constraints folded successfully. Payload size: {} bytes. (Public Peaks: {:?})",
        stark_package.proof_bytes.len(), stark_package.public_values
    );

    // Bincode serialize the entire package to send across the wire
    let transport_payload = bincode::serialize(&stark_package)?;

    // 5. Encrypt via AES-GCM and trigger gRPC send
    match client.secure_transmit_proof(&transport_payload, container_id).await {
        Ok(resp) => {
            if resp.success {
                info!("Transmission Verified Complete by Sentinel. Message: {}", resp.message);
                
                // 6. Threat Mitigation Logic
                if resp.action == 1 { // ACTION_KILL_PROCESS
                    // Simulated mapping of target_pid = 0 to our local captured pid = 101
                    let target_pid = if resp.target_pid == 0 { 101 } else { resp.target_pid };
                    error!("!!! SENTINEL DIRECTED ACTIVE MITIGATION !!!");
                    error!("Killing process {} due to STARK heuristic violation.", target_pid);
                    
                    // Note: We use an aggressive OS-level kill command for Windows simulation.
                    // In true deployment, we'd use cross-platform `libc::kill`.
                    let _ = std::process::Command::new("taskkill")
                        .args(&["/F", "/PID", &target_pid.to_string()])
                        .output();
                    
                    info!("Threat neutralised.");
                } else if resp.action == 2 { // ACTION_KILL_CONTAINER
                    error!("!!! SENTINEL DIRECTED CONTAINER NEUTRALIZATION !!!");
                    error!("Isolating and tearing down container: {}", resp.target_container);
                    
                    // Execute docker stop logic against the rogue container orchestrator layer
                    let _ = std::process::Command::new("docker")
                        .args(&["stop", &resp.target_container])
                        .output();
                    
                    info!("Container threat structurally neutralised.");
                }
            } else {
                error!("Transmission failed at Sentinel Application loop. Message: {}", resp.message);
            }
        },
        Err(e) => error!("Transport layer error: {:?}", e),
    }

    Ok(())
}
