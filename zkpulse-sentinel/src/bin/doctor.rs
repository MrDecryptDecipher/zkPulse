use std::fs;
use pqcrypto_kyber::kyber768;

fn main() {
    println!("--- ZkPulse Sentinel Diagnostic Doctor ---");
    
    println!("1. Testing entropy source (pqcrypto_kyber::keypair)...");
    match std::panic::catch_unwind(|| {
        kyber768::keypair()
    }) {
        Ok(_) => println!("   [OK] Entropy/Keygen successful."),
        Err(_) => println!("   [FAIL] Cryptographic keypair generation panicked!"),
    }

    println!("2. Testing local file write (diagnostic_test.bin)...");
    match fs::write("diagnostic_test.bin", b"test data") {
        Ok(_) => {
            println!("   [OK] File write successful.");
            let _ = fs::remove_file("diagnostic_test.bin");
        },
        Err(e) => println!("   [FAIL] File write failed: {:?}", e),
    }

    println!("3. Testing parent directory write (../diagnostic_parent.bin)...");
    match fs::write("../diagnostic_parent.bin", b"test data") {
        Ok(_) => {
            println!("   [OK] Parent directory write successful.");
            let _ = fs::remove_file("../diagnostic_parent.bin");
        },
        Err(e) => println!("   [FAIL] Parent directory write failed: {:?}", e),
    }

    println!("4. Checking networking availability (TCP bind 50051)...");
    match std::net::TcpListener::bind("127.0.0.1:50051") {
        Ok(_) => println!("   [OK] TCP Bind 50051 successful."),
        Err(e) => println!("   [FAIL] TCP Bind 50051 failed: {:?}", e),
    }

    println!("--- Diagnostics Complete ---");
}
