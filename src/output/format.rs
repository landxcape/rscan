use crate::core::network::NetworkInterfaceInfo;
use crate::output::report::{HostResult, ScanReport};
use anyhow::Result;
use comfy_table::modifiers::UTF8_ROUND_CORNERS;
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, Color, Row, Table};

fn apply_color_policy(table: &mut Table) {
    if std::env::var_os("NO_COLOR").is_some() {
        table.force_no_tty();
    }
}

pub fn print_interfaces_table(interfaces: &[NetworkInterfaceInfo]) {
    println!("Available Network Interfaces:\n");
    let mut table = Table::new();
    apply_color_policy(&mut table);
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_header(vec![
            Cell::new("Interface").fg(Color::Cyan),
            Cell::new("MAC Address").fg(Color::Green),
            Cell::new("IPs").fg(Color::Yellow),
            Cell::new("Status").fg(Color::Magenta),
        ]);

    for iface in interfaces {
        let status = if iface.is_up { "UP" } else { "DOWN" };
        let mac_str = iface
            .mac
            .map(|m| m.to_string())
            .unwrap_or_else(|| "None".to_string());
        let ips_str = iface
            .ips
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", ");

        table.add_row(Row::from(vec![
            Cell::new(&iface.name),
            Cell::new(mac_str),
            Cell::new(ips_str),
            Cell::new(status),
        ]));
    }

    println!("{table}");
}

pub fn print_table_report(report: &ScanReport) {
    println!("\nInterface : {}", report.interface);
    println!("Subnet    : {}", report.target_network);
    println!("Discovered: {} active host(s)\n", report.total_found);

    if report.hosts.is_empty() {
        println!("No hosts responded to ARP requests.");
        return;
    }

    let mut table = Table::new();
    apply_color_policy(&mut table);
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_header(vec![
            Cell::new("IP Address").fg(Color::Cyan),
            Cell::new("MAC Address").fg(Color::Green),
            Cell::new("Vendor").fg(Color::Yellow),
            Cell::new("Open Ports").fg(Color::Magenta),
        ]);

    for host in &report.hosts {
        let ports_str = if host.open_ports.is_empty() {
            "-".to_string()
        } else {
            host.open_ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };

        table.add_row(Row::from(vec![
            Cell::new(host.ip.to_string()),
            Cell::new(&host.mac),
            Cell::new(&host.vendor),
            Cell::new(ports_str),
        ]));
    }

    println!("{table}");
}

pub fn render_json_report(report: &ScanReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

pub fn print_json_report(report: &ScanReport) -> Result<()> {
    let json_str = render_json_report(report)?;
    println!("{json_str}");
    Ok(())
}

pub fn render_plain_report(hosts: &[HostResult]) -> String {
    hosts
        .iter()
        .map(|h| h.ip.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn print_plain_report(hosts: &[HostResult]) {
    if !hosts.is_empty() {
        println!("{}", render_plain_report(hosts));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_report() -> ScanReport {
        ScanReport {
            interface: "en0".to_string(),
            target_network: "192.168.1.0/24".to_string(),
            total_found: 2,
            hosts: vec![
                HostResult {
                    ip: Ipv4Addr::new(192, 168, 1, 1),
                    mac: "74:83:c2:1a:2b:3c".to_string(),
                    vendor: "Ubiquiti (Ubiquiti Networks Inc.)".to_string(),
                    open_ports: vec![22, 80],
                },
                HostResult {
                    ip: Ipv4Addr::new(192, 168, 1, 20),
                    mac: "b8:27:eb:d4:5e:6f".to_string(),
                    vendor: "Unknown Vendor".to_string(),
                    open_ports: vec![],
                },
            ],
        }
    }

    #[test]
    fn test_render_json_report_always_includes_open_ports() {
        let report = sample_report();
        let json = render_json_report(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["total_found"], 2);
        assert_eq!(
            parsed["hosts"][0]["open_ports"],
            serde_json::json!([22, 80])
        );
        assert_eq!(parsed["hosts"][1]["open_ports"], serde_json::json!([]));
    }

    #[test]
    fn test_render_plain_report() {
        let report = sample_report();
        assert_eq!(
            render_plain_report(&report.hosts),
            "192.168.1.1\n192.168.1.20"
        );
        assert_eq!(render_plain_report(&[]), "");
    }
}
