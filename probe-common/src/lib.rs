#![no_std]

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TelemetryEvent {
    pub pid: u32,
    // 1 = malloc, 2 = free, 3 = tcp_sendmsg, 4 = block_rq_issue
    pub event_type: u32, 
    // size allocated, bytes sent, or sectors written
    pub value: u64,      
}

// We don't implement aya::Pod here to keep it simple, we may just transmute safely or use byte casting.
