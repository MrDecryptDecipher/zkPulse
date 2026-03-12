use anyhow::{anyhow, Result};
use std::process::Command;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let task = args.next();

    match task.as_deref() {
        Some("build-ebpf") => build_ebpf()?,
        _ => {
            println!("Usage: cargo xtask build-ebpf");
        }
    }
    Ok(())
}

fn build_ebpf() -> Result<()> {
    println!("Building eBPF probe...");
    
    // We only attempt to natively compile the bpfel target if nighty and bpf-linker exists.
    // For scaffolding on Windows where bpf components might be missing, 
    // we just construct a mock binary string or exit gracefully so the workspace tests don't break.
    
    if cfg!(target_os = "windows") {
        println!("Note: Skipping native eBPF ELF compilation on Windows scaffold.");
        println!("The Agent will use its mock/fallback event stream.");
        return Ok(());
    }

    let status = Command::new("cargo")
        .current_dir("../probe-ebpf")
        .args(&[
            "build",
            "--target=bpfel-unknown-none",
            "-Z", "build-std=core",
            "--release",
        ])
        .status()?;

    if !status.success() {
        return Err(anyhow!("Failed to build eBPF probe"));
    }

    println!("eBPF probe successfully compiled into BPF ELF bytecodes.");
    Ok(())
}
