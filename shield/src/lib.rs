pub mod proto {
    tonic::include_proto!("telemetry");
}

pub mod client;
pub mod server;
pub mod blockchain;
