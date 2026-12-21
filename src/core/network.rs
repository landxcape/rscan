use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

#[cfg(not(target_os = "windows"))]
use pnet_datalink::{self, Config};
#[cfg(not(target_os = "windows"))]
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const fn new(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> Self {
        Self([a, b, c, d, e, f])
    }

    #[cfg(any(not(target_os = "windows"), test))]
    pub const fn zero() -> Self {
        Self([0; 6])
    }

    #[cfg(any(not(target_os = "windows"), test))]
    pub const fn broadcast() -> Self {
        Self([0xff; 6])
    }

    pub const fn octets(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

#[cfg(not(target_os = "windows"))]
impl From<pnet_datalink::MacAddr> for MacAddr {
    fn from(m: pnet_datalink::MacAddr) -> Self {
        Self([m.0, m.1, m.2, m.3, m.4, m.5])
    }
}

#[derive(Debug, Clone)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub mac: Option<MacAddr>,
    pub ips: Vec<IpNet>,
    pub is_up: bool,
    pub is_loopback: bool,
}

/// Enumerate available network interfaces without requiring Npcap/WinPcap on Windows
pub fn list_interfaces() -> Vec<NetworkInterfaceInfo> {
    #[cfg(not(target_os = "windows"))]
    {
        pnet_datalink::interfaces()
            .into_iter()
            .map(|iface| {
                let is_up = iface.is_up();
                let is_loopback = iface.is_loopback();
                let ips = iface
                    .ips
                    .into_iter()
                    .filter_map(|ip| IpNet::new(ip.ip(), ip.prefix()).ok())
                    .collect();
                NetworkInterfaceInfo {
                    name: iface.name,
                    mac: iface.mac.map(MacAddr::from),
                    ips,
                    is_up,
                    is_loopback,
                }
            })
            .collect()
    }

    #[cfg(target_os = "windows")]
    {
        windows_list_interfaces()
    }
}

#[cfg(target_os = "windows")]
fn windows_list_interfaces() -> Vec<NetworkInterfaceInfo> {
    use std::ffi::{CStr, c_char, c_void};
    use std::net::Ipv6Addr;
    use std::ptr;

    const AF_UNSPEC: u32 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const GAA_FLAG_INCLUDE_PREFIX: u32 = 0x0010;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_OPER_STATUS_UP: u32 = 1;

    #[repr(C)]
    struct SocketAddress {
        lp_sockaddr: *const u8,
        i_sockaddr_length: i32,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct IpAdapterUnicastAddress {
        length: u32,
        flags: u32,
        next: *mut IpAdapterUnicastAddress,
        address: SocketAddress,
        prefix_origin: i32,
        suffix_origin: i32,
        dad_state: i32,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        lease_lifetime: u32,
        on_link_prefix_length: u8,
    }

    // Prefix of Windows IP_ADAPTER_ADDRESSES_LH; only fields up to oper_status are read.
    #[allow(dead_code)]
    #[repr(C)]
    struct IpAdapterAddresses {
        length: u32,
        if_index: u32,
        next: *mut IpAdapterAddresses,
        adapter_name: *const c_char,
        first_unicast_address: *mut IpAdapterUnicastAddress,
        first_anycast_address: *mut c_void,
        first_multicast_address: *mut c_void,
        first_dns_server_address: *mut c_void,
        dns_suffix: *const u16,
        description: *const u16,
        friendly_name: *const u16,
        physical_address: [u8; 8],
        physical_address_length: u32,
        flags: u32,
        mtu: u32,
        if_type: u32,
        oper_status: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut c_void,
            adapter_addresses: *mut IpAdapterAddresses,
            size_pointer: *mut u32,
        ) -> u32;
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let s = String::from_utf16_lossy(slice);
            if s.is_empty() { None } else { Some(s) }
        }
    }

    let mut size: u32 = 15 * 1024;
    let mut buffer: Vec<u64> = Vec::new();
    let mut ok = false;

    for _ in 0..3 {
        buffer.resize(size.div_ceil(8) as usize, 0);
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAG_INCLUDE_PREFIX,
                ptr::null_mut(),
                buffer.as_mut_ptr() as *mut IpAdapterAddresses,
                &mut size,
            )
        };
        if ret == ERROR_SUCCESS {
            ok = true;
            break;
        }
        if ret != ERROR_BUFFER_OVERFLOW {
            return Vec::new();
        }
    }

    if !ok {
        return Vec::new();
    }

    let mut results = Vec::new();
    let mut cursor = buffer.as_ptr() as *const IpAdapterAddresses;

    while !cursor.is_null() {
        unsafe {
            let adapter = &*cursor;

            let name = wide_ptr_to_string(adapter.friendly_name)
                .or_else(|| {
                    if adapter.adapter_name.is_null() {
                        None
                    } else {
                        CStr::from_ptr(adapter.adapter_name)
                            .to_str()
                            .ok()
                            .map(str::to_owned)
                    }
                })
                .unwrap_or_else(|| format!("if{}", adapter.if_index));

            let mac = if adapter.physical_address_length == 6 {
                let p = adapter.physical_address;
                Some(MacAddr::new(p[0], p[1], p[2], p[3], p[4], p[5]))
            } else {
                None
            };

            let mut ips = Vec::new();
            let mut unicast = adapter.first_unicast_address;
            while !unicast.is_null() {
                let ua = &*unicast;
                let sockaddr = ua.address.lp_sockaddr;
                let sa_len = ua.address.i_sockaddr_length;
                if !sockaddr.is_null() && sa_len >= 2 {
                    let family = u16::from_ne_bytes([*sockaddr, *sockaddr.add(1)]);
                    if family == AF_INET && sa_len >= 8 && ua.on_link_prefix_length <= 32 {
                        let ip = Ipv4Addr::new(
                            *sockaddr.add(4),
                            *sockaddr.add(5),
                            *sockaddr.add(6),
                            *sockaddr.add(7),
                        );
                        if let Ok(net) = IpNet::new(IpAddr::V4(ip), ua.on_link_prefix_length) {
                            ips.push(net);
                        }
                    } else if family == AF_INET6 && sa_len >= 24 && ua.on_link_prefix_length <= 128
                    {
                        let mut octets = [0u8; 16];
                        ptr::copy_nonoverlapping(sockaddr.add(8), octets.as_mut_ptr(), 16);
                        let ip = Ipv6Addr::from(octets);
                        if let Ok(net) = IpNet::new(IpAddr::V6(ip), ua.on_link_prefix_length) {
                            ips.push(net);
                        }
                    }
                }
                unicast = ua.next;
            }

            results.push(NetworkInterfaceInfo {
                name,
                mac,
                ips,
                is_up: adapter.oper_status == IF_OPER_STATUS_UP,
                is_loopback: adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK,
            });

            cursor = adapter.next;
        }
    }

    results
}

/// Select the requested interface or auto-pick the first up non-loopback IPv4 interface
pub fn select_interface(
    interfaces: &[NetworkInterfaceInfo],
    requested: Option<&str>,
) -> Result<NetworkInterfaceInfo> {
    let found = match requested {
        Some(name) => interfaces.iter().find(|iface| iface.name == name),
        None => interfaces.iter().find(|iface| {
            iface.is_up && !iface.is_loopback && iface.ips.iter().any(|ip| ip.addr().is_ipv4())
        }),
    };

    found
        .cloned()
        .context("Could not determine a valid network interface.")
}

/// Pick the interface's IPv4 address, preferring one contained in `target` if provided
pub fn resolve_source_ip(
    iface: &NetworkInterfaceInfo,
    target: Option<Ipv4Net>,
) -> Result<Ipv4Addr> {
    if let Some(target_net) = target
        && let Some(matching) = iface.ips.iter().find_map(|ip| match ip.addr() {
            IpAddr::V4(v4) if target_net.contains(&v4) => Some(v4),
            _ => None,
        })
    {
        return Ok(matching);
    }

    iface
        .ips
        .iter()
        .find_map(|ip| match ip.addr() {
            IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .context(format!("Interface '{}' has no IPv4 address.", iface.name))
}

/// Validate explicit target CIDR or infer from the interface, enforcing IPv4 & /16 guardrails
pub fn validate_target_network(
    iface: &NetworkInterfaceInfo,
    target: Option<IpNet>,
    allow_large_subnet: bool,
) -> Result<Ipv4Net> {
    let target_network = match target {
        Some(IpNet::V4(v4)) => v4.trunc(),
        Some(IpNet::V6(_)) => bail!("ARP scanning is only supported for IPv4 networks."),
        None => infer_subnet(iface)?,
    };

    if target_network.prefix_len() < 16 && !allow_large_subnet {
        bail!(
            "Target network {} (/{}) contains more than 65,534 potential hosts. Scanning networks larger than /16 can cause severe network congestion. Pass --allow-large-subnet to proceed.",
            target_network,
            target_network.prefix_len()
        );
    }

    Ok(target_network)
}

/// Verify if the process has administrative privileges or capabilities required for raw sockets
pub fn check_privileges() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            bail!(
                "Administrative privileges (root) are required to access /dev/bpf on macOS. Please run with sudo."
            );
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // On Linux, non-root users may have CAP_NET_RAW / CAP_NET_ADMIN capabilities set via setcap.
        // Datalink channel creation will attempt to open sockets and return actionable errors if unauthorized.
    }

    Ok(())
}

/// Create an Ethernet datalink channel with a short read timeout for clean shutdown
#[cfg(not(target_os = "windows"))]
pub fn create_datalink_channel(
    iface_name: &str,
) -> Result<(
    Box<dyn pnet_datalink::DataLinkSender>,
    Box<dyn pnet_datalink::DataLinkReceiver>,
)> {
    let iface = pnet_datalink::interfaces()
        .into_iter()
        .find(|i| i.name == iface_name)
        .context(format!("Interface '{iface_name}' is no longer available."))?;

    let config = Config {
        read_timeout: Some(Duration::from_millis(100)),
        ..Default::default()
    };

    match pnet_datalink::channel(&iface, config) {
        Ok(pnet_datalink::Channel::Ethernet(tx, rx)) => Ok((tx, rx)),
        Ok(_) => bail!(
            "Unsupported datalink channel type on interface '{}'",
            iface.name
        ),
        Err(e) => {
            #[cfg(target_os = "linux")]
            {
                bail!(
                    "Failed to create raw datalink channel on '{}': {}. Ensure you are running as root or have granted network capabilities: 'sudo setcap cap_net_raw,cap_net_admin+eip <binary>'",
                    iface.name,
                    e
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                bail!(
                    "Failed to create raw datalink channel on '{}': {}. Please run with elevated privileges (sudo).",
                    iface.name,
                    e
                );
            }
        }
    }
}

/// Infer IPv4 subnet from the assigned interface addresses
pub fn infer_subnet(iface: &NetworkInterfaceInfo) -> Result<Ipv4Net> {
    for ip_net in &iface.ips {
        if let IpAddr::V4(ipv4) = ip_net.addr() {
            let prefix = ip_net.prefix_len();
            return Ipv4Net::new(ipv4, prefix)
                .map(|net| net.trunc())
                .context("Failed to calculate IPv4 subnet from interface IP");
        }
    }
    bail!(
        "Interface '{}' does not have an assigned IPv4 address to infer subnet from. Please specify --target manually.",
        iface.name
    );
}

/// Calculate number of addresses yielded by `ipnet::Ipv4Net::hosts()`
pub fn calculate_host_count(net: Ipv4Net) -> u64 {
    match net.prefix_len() {
        32 => 1,
        31 => 2,
        prefix => (1u64 << (32 - prefix)) - 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_iface(
        name: &str,
        ips: Vec<&str>,
        is_up: bool,
        is_loopback: bool,
    ) -> NetworkInterfaceInfo {
        NetworkInterfaceInfo {
            name: name.to_string(),
            mac: Some(MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)),
            ips: ips.into_iter().map(|s| s.parse().unwrap()).collect(),
            is_up,
            is_loopback,
        }
    }

    #[test]
    fn test_calculate_host_count_matches_ipnet_hosts() {
        for cidr in [
            "192.168.1.0/24",
            "10.0.0.0/28",
            "10.0.0.0/30",
            "10.0.0.0/31",
            "10.0.0.1/32",
        ] {
            let net: Ipv4Net = cidr.parse().unwrap();
            assert_eq!(
                calculate_host_count(net),
                net.hosts().count() as u64,
                "{cidr}"
            );
        }

        let net_16: Ipv4Net = "10.0.0.0/16".parse().unwrap();
        assert_eq!(calculate_host_count(net_16), 65534);
    }

    #[test]
    fn test_validate_target_network_guardrails() {
        let iface = sample_iface("en0", vec!["192.168.1.10/24"], true, false);

        let inferred = validate_target_network(&iface, None, false).unwrap();
        assert_eq!(inferred, "192.168.1.0/24".parse::<Ipv4Net>().unwrap());

        let v6_target: IpNet = "fe80::/64".parse().unwrap();
        assert!(validate_target_network(&iface, Some(v6_target), false).is_err());

        let large_target: IpNet = "10.0.0.0/8".parse().unwrap();
        assert!(validate_target_network(&iface, Some(large_target), false).is_err());
        assert!(validate_target_network(&iface, Some(large_target), true).is_ok());
    }

    #[test]
    fn test_resolve_source_ip_prefers_matching_subnet() {
        let iface = sample_iface("en0", vec!["10.0.0.5/24", "192.168.1.20/24"], true, false);
        let target: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        assert_eq!(
            resolve_source_ip(&iface, Some(target)).unwrap(),
            Ipv4Addr::new(192, 168, 1, 20)
        );
        assert_eq!(
            resolve_source_ip(&iface, None).unwrap(),
            Ipv4Addr::new(10, 0, 0, 5)
        );
    }

    #[test]
    fn test_select_interface_skips_loopback_and_down() {
        let ifaces = vec![
            sample_iface("lo0", vec!["127.0.0.1/8"], true, true),
            sample_iface("en1", vec!["10.0.0.2/24"], false, false),
            sample_iface("en0", vec!["192.168.1.2/24"], true, false),
        ];
        assert_eq!(select_interface(&ifaces, None).unwrap().name, "en0");
        assert_eq!(select_interface(&ifaces, Some("en1")).unwrap().name, "en1");
        assert!(select_interface(&ifaces, Some("missing")).is_err());
    }
}
