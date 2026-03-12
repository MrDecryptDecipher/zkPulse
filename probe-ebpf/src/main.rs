#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{kprobe, map, uprobe, tracepoint},
    maps::RingBuf,
    programs::ProbeContext,
    programs::TracePointContext,
};

use probe_common::TelemetryEvent;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[uprobe]
pub fn zkpulse_malloc(ctx: ProbeContext) -> u32 {
    match try_zkpulse_malloc(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret as u32,
    }
}

fn try_zkpulse_malloc(ctx: ProbeContext) -> Result<u32, i64> {
    let size: usize = ctx.arg(0).ok_or(1)?;

    if let Some(mut buf) = EVENTS.reserve::<TelemetryEvent>(0) {
        let event = TelemetryEvent {
            pid: ctx.pid(),
            event_type: 1, // malloc
            value: size as u64,
        };
        unsafe {
            core::ptr::write(buf.as_mut_ptr(), event);
        }
        buf.submit(0);
    }
    Ok(0)
}

#[uprobe]
pub fn zkpulse_free(ctx: ProbeContext) -> u32 {
    match try_zkpulse_free(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret as u32,
    }
}

fn try_zkpulse_free(ctx: ProbeContext) -> Result<u32, i64> {
    if let Some(mut buf) = EVENTS.reserve::<TelemetryEvent>(0) {
        let event = TelemetryEvent {
            pid: ctx.pid(),
            event_type: 2, // free
            value: 0,
        };
        unsafe {
            core::ptr::write(buf.as_mut_ptr(), event);
        }
        buf.submit(0);
    }
    Ok(0)
}

#[kprobe]
pub fn zk_tcp_sendmsg(ctx: ProbeContext) -> u32 {
    match try_zk_tcp_sendmsg(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret as u32,
    }
}

fn try_zk_tcp_sendmsg(ctx: ProbeContext) -> Result<u32, i64> {
    // arg(1) is size
    // Using a simplistic heuristic for size for the scaffold
    let size: usize = ctx.arg(2).unwrap_or(0); 

    if let Some(mut buf) = EVENTS.reserve::<TelemetryEvent>(0) {
        let event = TelemetryEvent {
            pid: ctx.pid(),
            event_type: 3, // tcp_sendmsg
            value: size as u64,
        };
        unsafe {
            core::ptr::write(buf.as_mut_ptr(), event);
        }
        buf.submit(0);
    }
    Ok(0)
}

#[tracepoint]
pub fn zk_block_rq_issue(ctx: TracePointContext) -> u32 {
    match try_zk_block_rq_issue(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret as u32,
    }
}

fn try_zk_block_rq_issue(ctx: TracePointContext) -> Result<u32, i64> {
    if let Some(mut buf) = EVENTS.reserve::<TelemetryEvent>(0) {
        let event = TelemetryEvent {
            pid: ctx.pid(),
            event_type: 4, // block_rq_issue
            value: 1, // 1 block operation
        };
        unsafe {
            core::ptr::write(buf.as_mut_ptr(), event);
        }
        buf.submit(0);
    }
    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
