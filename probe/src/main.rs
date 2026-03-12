use aya::programs::UProbe;
use aya::{include_bytes_aligned, Ebpf};
use aya::maps::RingBuf;
use log::{info, warn, debug};
use tokio::signal;
use std::ptr;
use probe_common::TelemetryEvent;

pub mod streamer;

// Path to the dummy or compiled eBPF ELF binary. 
// Note: In a real system, `probe-ebpf` would be compiled with `cargo xtask build-ebpf`
// and embedded here or loaded at runtime.
const BPF_OBJ: &[u8] = &[]; // For scaffolding on windows, we keep this empty or load dynamically.

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    env_logger::init();

    // In a prod environment we bump memlock. On Windows this won't compile unless cfg OS.
    #[cfg(target_os = "linux")]
    {
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        unsafe {
            libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
        }
    }

    // To prevent total compilation failure when ELF is missing, we load conditionally
    let mut bpf = if BPF_OBJ.is_empty() {
        warn!("BPF_OBJ is empty! Using Ebpf::load_file if available...");
        // In dev, load from target dir
        Ebpf::load_file("../target/bpfel-unknown-none/debug/probe-ebpf")?
    } else {
        Ebpf::load(BPF_OBJ)?
    };

    if let Err(e) = EbpfLogger::init(&mut bpf) {
        warn!("failed to initialize eBPF logger: {}", e);
    }

    let program: &mut UProbe = bpf.program_mut("zkpulse_malloc").unwrap().try_into()?;
    program.load()?;
    program.attach(Some("malloc"), 0, "libc", None)?;

    let program_free: &mut UProbe = bpf.program_mut("zkpulse_free").unwrap().try_into()?;
    program_free.load()?;
    program_free.attach(Some("free"), 0, "libc", None)?;

    use aya::programs::{KProbe, TracePoint};
    
    let program_tcp: &mut KProbe = bpf.program_mut("zk_tcp_sendmsg").unwrap().try_into()?;
    program_tcp.load()?;
    program_tcp.attach("tcp_sendmsg", 0)?;

    let program_block: &mut TracePoint = bpf.program_mut("zk_block_rq_issue").unwrap().try_into()?;
    program_block.load()?;
    program_block.attach("block", "block_rq_issue")?;

    // Initialize our IPC channel simulating cross-module data streams
    let (tx, mut rx) = tokio::sync::mpsc::channel::<TelemetryEvent>(1000);
    let streamer = streamer::TelemetryStreamer::new(tx);

    info!("Waiting for events...");
    
    // Poll the RingBuffer asynchronously
    tokio::spawn(async move {
        loop {
            // Wait for events
            tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
            
            #[cfg(target_os = "linux")]
            while let Some(item) = events.next() {
                // Ensure length matches our struct
                if item.len() < std::mem::size_of::<TelemetryEvent>() {
                    continue;
                }
                
                let event = unsafe { ptr::read_unaligned(item.as_ptr() as *const TelemetryEvent) };
                info!("Captured event: pid={}, type={}, value={}", event.pid, event.event_type, event.value);
                
                // Stream to Prover module via IPC
                if let Err(e) = streamer.stream_event(event).await {
                    warn!("Failed to stream event: {}", e);
                }
            }
        }
    });

    // Mock receiver loop for scaffolding
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            debug!("Prover received via IPC: {:?}", event);
        }
    });

    info!("eBPF Probe active. Waiting for Ctrl-C...");
    signal::ctrl_c().await?;
    info!("Exiting...");

    Ok(())
}
