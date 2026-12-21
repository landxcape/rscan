use crate::cli::Cli;
use crate::core::network::{
    MacAddr, calculate_host_count, check_privileges, list_interfaces, resolve_source_ip,
    select_interface, validate_target_network,
};
use crate::core::port::scan_ports;
use crate::output::format::{
    print_interfaces_table, print_json_report, print_plain_report, print_table_report,
};
use crate::output::{HostResult, ScanReport};
use anyhow::Result;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

#[cfg(not(target_os = "windows"))]
use crate::core::arp::{broadcast_arp_requests, spawn_arp_listener};
#[cfg(not(target_os = "windows"))]
use crate::core::network::create_datalink_channel;
#[cfg(not(target_os = "windows"))]
use anyhow::Context;
#[cfg(not(target_os = "windows"))]
use std::pin::Pin;
#[cfg(not(target_os = "windows"))]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "windows")]
use crate::core::arp::scan_windows_subnet;

const ARP_CHANNEL_CAPACITY: usize = 4096;

pub async fn run_scan(config: Cli) -> Result<()> {
    let interfaces = list_interfaces();

    // 1. Handle unprivileged --list-interfaces flag
    if config.list_interfaces {
        print_interfaces_table(&interfaces);
        return Ok(());
    }

    // 2. Check for administrative privileges before raw socket usage
    check_privileges()?;

    // 3. Resolve the interface
    let iface = select_interface(&interfaces, config.interface.as_deref())?;

    let mac_display = iface
        .mac
        .map(|m| m.to_string())
        .unwrap_or_else(|| "00:00:00:00:00:00".to_string());

    // 4. Resolve target network (manual target or auto-inferred subnet) and guardrails
    let target_network = validate_target_network(&iface, config.target, config.allow_large_subnet)?;

    // Extract source IPv4 (preferring an IP inside target_network when available)
    let source_ip = resolve_source_ip(&iface, Some(target_network))?;

    let quiet_mode = config.json || config.plain;
    if !quiet_mode && !target_network.contains(&source_ip) {
        eprintln!(
            "Warning: source IP {} on '{}' is outside target network {}.",
            source_ip, iface.name, target_network
        );
    }

    if !quiet_mode {
        println!("Bound Interface : {} ({})", iface.name, mac_display);
        println!("Source IP       : {}", source_ip);
        println!("Target Network  : {}", target_network);
        if config.no_ports {
            println!("Port Scanning   : Disabled");
        } else {
            println!("Target Ports    : {:?}", &config.ports[..]);
        }
    }

    let (tx_results, mut rx_results) = mpsc::channel::<(Ipv4Addr, MacAddr)>(ARP_CHANNEL_CAPACITY);

    let host_count = calculate_host_count(target_network);
    if !quiet_mode {
        println!("Scanning ARP for {host_count} hosts...");
    }

    // 5. Initiate ARP discovery concurrently with reply collection
    let mut hosts_map: HashMap<Ipv4Addr, HostResult> = HashMap::new();
    let mut port_scan_tasks: JoinSet<(Ipv4Addr, Vec<u16>)> = JoinSet::new();
    let semaphore = Arc::new(Semaphore::new(config.concurrency));
    let port_timeout = Duration::from_millis(config.port_timeout_ms);
    let target_ports = config.ports.0.clone();
    let arp_wait_duration = Duration::from_secs(config.timeout);

    #[cfg(not(target_os = "windows"))]
    let arp_error = {
        let source_mac = iface
            .mac
            .context(format!("Interface '{}' has no MAC address.", iface.name))?;
        let (_, rx) = create_datalink_channel(&iface.name)?;
        let (tx, _) = create_datalink_channel(&iface.name)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let mut listener_handle =
            spawn_arp_listener(rx, tx_results.clone(), Arc::clone(&stop_flag));
        let mut broadcast_handle = tokio::spawn(broadcast_arp_requests(
            tx,
            source_mac,
            source_ip,
            target_network,
            config.arp_delay_us,
            Arc::clone(&stop_flag),
        ));
        drop(tx_results);

        let mut broadcast_done = false;
        let mut arp_wait_timer: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut first_error: Option<anyhow::Error> = None;

        loop {
            tokio::select! {
                res = &mut broadcast_handle, if !broadcast_done => {
                    broadcast_done = true;
                    match res {
                        Ok(Ok(())) => {
                            arp_wait_timer = Some(Box::pin(tokio::time::sleep(arp_wait_duration)));
                        }
                        Ok(Err(e)) => {
                            first_error = Some(e);
                            stop_flag.store(true, Ordering::Relaxed);
                            break;
                        }
                        Err(e) => {
                            first_error = Some(anyhow::Error::from(e).context("ARP broadcast task failed"));
                            stop_flag.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
                maybe_reply = rx_results.recv() => {
                    match maybe_reply {
                        Some((ip, mac_addr)) => {
                            record_host_and_spawn_ports(
                                ip,
                                mac_addr,
                                target_network,
                                &config,
                                &target_ports,
                                port_timeout,
                                &semaphore,
                                &mut hosts_map,
                                &mut port_scan_tasks,
                            );
                        }
                        None => break,
                    }
                }
                Some(res) = port_scan_tasks.join_next(), if !port_scan_tasks.is_empty() => {
                    if let Ok((ip, ports)) = res
                        && let Some(host) = hosts_map.get_mut(&ip)
                    {
                        host.open_ports = ports;
                    }
                }
                _ = async {
                    if let Some(timer) = arp_wait_timer.as_mut() {
                        timer.as_mut().await;
                    }
                }, if arp_wait_timer.is_some() => {
                    break;
                }
            }
        }

        stop_flag.store(true, Ordering::Relaxed);
        if !broadcast_done {
            let _ = broadcast_handle.await;
        }
        if let Ok(Err(e)) = (&mut listener_handle).await
            && first_error.is_none()
        {
            first_error = Some(e);
        }
        first_error
    };

    #[cfg(target_os = "windows")]
    let arp_error = {
        let mut arp_handle = tokio::spawn(scan_windows_subnet(
            target_network,
            tx_results.clone(),
            config.concurrency,
        ));
        drop(tx_results);

        let arp_wait_timer = tokio::time::sleep(arp_wait_duration);
        tokio::pin!(arp_wait_timer);
        let mut arp_done = false;
        let mut first_error: Option<anyhow::Error> = None;

        loop {
            tokio::select! {
                res = &mut arp_handle, if !arp_done => {
                    arp_done = true;
                    match res {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            first_error = Some(e);
                            break;
                        }
                        Err(e) => {
                            first_error = Some(anyhow::Error::from(e).context("Windows ARP scan task failed"));
                            break;
                        }
                    }
                }
                maybe_reply = rx_results.recv() => {
                    match maybe_reply {
                        Some((ip, mac_addr)) => {
                            record_host_and_spawn_ports(
                                ip,
                                mac_addr,
                                target_network,
                                &config,
                                &target_ports,
                                port_timeout,
                                &semaphore,
                                &mut hosts_map,
                                &mut port_scan_tasks,
                            );
                        }
                        None => break,
                    }
                }
                Some(res) = port_scan_tasks.join_next(), if !port_scan_tasks.is_empty() => {
                    if let Ok((ip, ports)) = res
                        && let Some(host) = hosts_map.get_mut(&ip)
                    {
                        host.open_ports = ports;
                    }
                }
                _ = &mut arp_wait_timer => {
                    break;
                }
            }
        }

        if !arp_done {
            arp_handle.abort();
            let _ = arp_handle.await;
        }
        first_error
    };

    if let Some(err) = arp_error {
        port_scan_tasks.abort_all();
        return Err(err);
    }

    // 6. Wait for all in-flight port scans to complete cleanly (no silent truncation)
    while let Some(res) = port_scan_tasks.join_next().await {
        if let Ok((ip, ports)) = res
            && let Some(host) = hosts_map.get_mut(&ip)
        {
            host.open_ports = ports;
        }
    }

    let mut hosts: Vec<HostResult> = hosts_map.into_values().collect();
    hosts.sort_by_key(|h| h.ip);

    let report = ScanReport {
        interface: iface.name,
        target_network: target_network.to_string(),
        total_found: hosts.len(),
        hosts,
    };

    if config.plain {
        print_plain_report(&report.hosts);
    } else if config.json {
        print_json_report(&report)?;
    } else {
        print_table_report(&report);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_host_and_spawn_ports(
    ip: Ipv4Addr,
    mac_addr: MacAddr,
    target_network: ipnet::Ipv4Net,
    config: &Cli,
    target_ports: &[u16],
    port_timeout: Duration,
    semaphore: &Arc<Semaphore>,
    hosts_map: &mut HashMap<Ipv4Addr, HostResult>,
    port_scan_tasks: &mut JoinSet<(Ipv4Addr, Vec<u16>)>,
) {
    if hosts_map.contains_key(&ip) || !target_network.contains(&ip) {
        return;
    }

    let vendor_info = manuf::vendor(mac_addr.octets())
        .map(|(short, long)| format!("{} ({})", short, long))
        .unwrap_or_else(|| "Unknown Vendor".to_string());

    hosts_map.insert(
        ip,
        HostResult {
            ip,
            mac: mac_addr.to_string(),
            vendor: vendor_info,
            open_ports: Vec::new(),
        },
    );

    if !config.no_ports && !target_ports.is_empty() {
        let sem = Arc::clone(semaphore);
        port_scan_tasks.spawn(scan_ports(ip, target_ports.to_vec(), port_timeout, sem));
    }
}
