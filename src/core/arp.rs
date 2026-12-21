use crate::core::network::MacAddr;
use anyhow::Result;
use std::net::Ipv4Addr;
use tokio::sync::mpsc::Sender;

#[cfg(not(target_os = "windows"))]
use anyhow::Context;
#[cfg(not(target_os = "windows"))]
use pnet_datalink::{DataLinkReceiver, DataLinkSender};
#[cfg(not(target_os = "windows"))]
use std::io::ErrorKind;
#[cfg(not(target_os = "windows"))]
use std::sync::Arc;
#[cfg(not(target_os = "windows"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_os = "windows"))]
use std::time::Duration;
#[cfg(not(target_os = "windows"))]
use tokio::task::JoinHandle;

#[cfg(any(not(target_os = "windows"), test))]
pub const ARP_FRAME_LEN: usize = 42;
#[cfg(any(not(target_os = "windows"), test))]
const ETHERTYPE_ARP: [u8; 2] = [0x08, 0x06];
#[cfg(any(not(target_os = "windows"), test))]
const ARP_HTYPE_ETHERNET: [u8; 2] = [0x00, 0x01];
#[cfg(any(not(target_os = "windows"), test))]
const ARP_PTYPE_IPV4: [u8; 2] = [0x08, 0x00];
#[cfg(any(not(target_os = "windows"), test))]
const ARP_HLEN_ETHERNET: u8 = 6;
#[cfg(any(not(target_os = "windows"), test))]
const ARP_PLEN_IPV4: u8 = 4;
#[cfg(any(not(target_os = "windows"), test))]
const ARP_OP_REQUEST: [u8; 2] = [0x00, 0x01];
#[cfg(any(not(target_os = "windows"), test))]
const ARP_OP_REPLY: [u8; 2] = [0x00, 0x02];

/// Build a 42-byte Ethernet + IPv4 ARP request frame without allocating or panicking
#[cfg(any(not(target_os = "windows"), test))]
pub fn build_arp_request(
    buffer: &mut [u8; ARP_FRAME_LEN],
    source_mac: MacAddr,
    source_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
) {
    buffer[0..6].copy_from_slice(&MacAddr::broadcast().octets());
    buffer[6..12].copy_from_slice(&source_mac.octets());
    buffer[12..14].copy_from_slice(&ETHERTYPE_ARP);
    buffer[14..16].copy_from_slice(&ARP_HTYPE_ETHERNET);
    buffer[16..18].copy_from_slice(&ARP_PTYPE_IPV4);
    buffer[18] = ARP_HLEN_ETHERNET;
    buffer[19] = ARP_PLEN_IPV4;
    buffer[20..22].copy_from_slice(&ARP_OP_REQUEST);
    buffer[22..28].copy_from_slice(&source_mac.octets());
    buffer[28..32].copy_from_slice(&source_ip.octets());
    buffer[32..38].copy_from_slice(&MacAddr::zero().octets());
    buffer[38..42].copy_from_slice(&target_ip.octets());
}

/// Parse an Ethernet + IPv4 ARP reply frame, validating header types and address lengths
#[cfg(any(not(target_os = "windows"), test))]
pub fn parse_arp_reply(frame: &[u8]) -> Option<(Ipv4Addr, MacAddr)> {
    if frame.len() < ARP_FRAME_LEN {
        return None;
    }
    if frame[12..14] != ETHERTYPE_ARP
        || frame[14..16] != ARP_HTYPE_ETHERNET
        || frame[16..18] != ARP_PTYPE_IPV4
        || frame[18] != ARP_HLEN_ETHERNET
        || frame[19] != ARP_PLEN_IPV4
        || frame[20..22] != ARP_OP_REPLY
    {
        return None;
    }

    let sender_mac = MacAddr::new(
        frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    );
    let sender_ip = Ipv4Addr::new(frame[28], frame[29], frame[30], frame[31]);
    Some((sender_ip, sender_mac))
}

/// Broadcast ARP requests to every host in the target subnet (Unix/macOS/Linux via raw Ethernet frames)
#[cfg(not(target_os = "windows"))]
pub async fn broadcast_arp_requests(
    mut tx: Box<dyn DataLinkSender>,
    source_mac: MacAddr,
    source_ip: Ipv4Addr,
    target_network: ipnet::Ipv4Net,
    delay_us: u64,
    stop_flag: Arc<AtomicBool>,
) -> Result<()> {
    let mut frame = [0u8; ARP_FRAME_LEN];

    for target_ip in target_network.hosts() {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }

        build_arp_request(&mut frame, source_mac, source_ip, target_ip);

        if let Some(res) = tx.send_to(&frame, None) {
            res.context("Failed to send ARP packet")?;
        }

        if delay_us > 0 {
            tokio::time::sleep(Duration::from_micros(delay_us)).await;
        }
    }

    Ok(())
}

/// Spawns a blocking listener on the datalink channel capturing ARP replies (Unix/macOS/Linux)
#[cfg(not(target_os = "windows"))]
pub fn spawn_arp_listener(
    mut rx: Box<dyn DataLinkReceiver>,
    tx_results: Sender<(Ipv4Addr, MacAddr)>,
    stop_flag: Arc<AtomicBool>,
) -> JoinHandle<Result<()>> {
    tokio::task::spawn_blocking(move || -> Result<()> {
        while !stop_flag.load(Ordering::Relaxed) {
            match rx.next() {
                Ok(frame) => {
                    if let Some(entry) = parse_arp_reply(frame)
                        && tx_results.blocking_send(entry).is_err()
                    {
                        break;
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    continue;
                }
                Err(e) => {
                    return Err(e).context("Error receiving ARP packet");
                }
            }
        }
        Ok(())
    })
}

// ============================================================================
// Windows Native ARP implementation (via iphlpapi.dll SendARP, zero drivers needed)
// ============================================================================

#[cfg(target_os = "windows")]
const MAX_WINDOWS_ARP_WORKERS: usize = 256;

#[cfg(target_os = "windows")]
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn SendARP(dest_ip: u32, src_ip: u32, mac_addr: *mut u8, phy_addr_len: *mut u32) -> u32;
}

#[cfg(target_os = "windows")]
fn send_arp_probe(ip: Ipv4Addr) -> Option<MacAddr> {
    // Windows SendARP expects IPAddr in network byte order packed in u32
    let dest_ip = u32::from_ne_bytes(ip.octets());
    let mut mac_buf = [0u8; 6];
    let mut mac_len = 6u32;

    let res = unsafe { SendARP(dest_ip, 0, mac_buf.as_mut_ptr(), &mut mac_len) };

    if res == 0 && mac_len == 6 {
        Some(MacAddr::new(
            mac_buf[0], mac_buf[1], mac_buf[2], mac_buf[3], mac_buf[4], mac_buf[5],
        ))
    } else {
        None
    }
}

/// Concurrently resolves ARP entries for an entire subnet on Windows using native OS SendARP
#[cfg(target_os = "windows")]
pub async fn scan_windows_subnet(
    target_network: ipnet::Ipv4Net,
    tx_results: Sender<(Ipv4Addr, MacAddr)>,
    concurrency: usize,
) -> Result<()> {
    use std::sync::Arc;
    use tokio::sync::Semaphore;
    use tokio::task::JoinSet;

    let worker_limit = concurrency.clamp(1, MAX_WINDOWS_ARP_WORKERS);
    let semaphore = Arc::new(Semaphore::new(worker_limit));
    let mut tasks = JoinSet::new();

    for ip in target_network.hosts() {
        let sem = Arc::clone(&semaphore);
        let tx = tx_results.clone();

        tasks.spawn(async move {
            let Ok(_permit) = sem.acquire().await else {
                return;
            };

            // SendARP is a blocking synchronous system call; run on bounded worker pool
            let result = tokio::task::spawn_blocking(move || send_arp_probe(ip)).await;
            if let Ok(Some(mac)) = result {
                let _ = tx.send((ip, mac)).await;
            }
        });
    }

    while tasks.join_next().await.is_some() {}

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_arp_request_and_parse_reply() {
        let src_mac = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
        let src_ip = Ipv4Addr::new(192, 168, 1, 10);
        let target_ip = Ipv4Addr::new(192, 168, 1, 1);

        let mut frame = [0u8; ARP_FRAME_LEN];
        build_arp_request(&mut frame, src_mac, src_ip, target_ip);

        assert_eq!(&frame[0..6], &[0xff; 6]);
        assert_eq!(&frame[6..12], &src_mac.octets());
        assert_eq!(&frame[12..14], &ETHERTYPE_ARP);
        assert_eq!(&frame[20..22], &ARP_OP_REQUEST);
        assert_eq!(&frame[28..32], &src_ip.octets());
        assert_eq!(&frame[38..42], &target_ip.octets());

        // Requests must be rejected by parse_arp_reply
        assert_eq!(parse_arp_reply(&frame), None);

        // Flip opcode to Reply and parse
        frame[20..22].copy_from_slice(&ARP_OP_REPLY);
        assert_eq!(parse_arp_reply(&frame), Some((src_ip, src_mac)));
    }

    #[test]
    fn test_parse_arp_reply_rejects_invalid_frames() {
        assert_eq!(parse_arp_reply(&[0u8; 41]), None);

        let mut frame = [0u8; ARP_FRAME_LEN];
        build_arp_request(
            &mut frame,
            MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        );
        frame[20..22].copy_from_slice(&ARP_OP_REPLY);

        // Wrong ethertype
        let mut bad = frame;
        bad[12..14].copy_from_slice(&[0x08, 0x00]);
        assert_eq!(parse_arp_reply(&bad), None);

        // Wrong hardware type
        let mut bad = frame;
        bad[14..16].copy_from_slice(&[0x00, 0x06]);
        assert_eq!(parse_arp_reply(&bad), None);

        // Wrong protocol type
        let mut bad = frame;
        bad[16..18].copy_from_slice(&[0x86, 0xdd]);
        assert_eq!(parse_arp_reply(&bad), None);

        // Wrong addr lengths
        let mut bad = frame;
        bad[18] = 4;
        assert_eq!(parse_arp_reply(&bad), None);

        let mut bad = frame;
        bad[19] = 16;
        assert_eq!(parse_arp_reply(&bad), None);
    }
}
