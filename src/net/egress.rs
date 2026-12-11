pub struct Egress {
    pub if_index: u32,
    #[allow(dead_code)]
    pub gateway: Option<String>,
    pub vpn_active: bool,
    #[allow(dead_code)]
    pub fake_ip_active: bool,
}

/// Returns true if `ip` is inside `198.18.0.0/15` (RFC 2544 benchmark range) or
/// `240.0.0.0/4` excluding `255.255.255.255` (RFC 1112 Class E / reserved range,
/// e.g. `240.0.0.x` / `240.1.1.1`), both used by Clash / Mihomo / sing-box / Nekoray
/// Fake-IP TUN proxies (#46/#69/#75).
pub fn is_fake_ip_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    (a == 198 && (b & 0xFE) == 18) || (a >= 240 && !ip.is_broadcast())
}

/// Returns true if `ip` is an IPv4 Fake-IP in `198.18.0.0/15` or `240.0.0.0/4`.
#[allow(dead_code)]
pub fn is_fake_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_fake_ip_v4(v4),
        std::net::IpAddr::V6(_) => false,
    }
}

/// Returns true if any parsed address falls inside a Fake-IP (`198.18.0.0/15` or `240.0.0.0/4`) range.
#[allow(dead_code)]
pub fn has_fake_ip_addr(addrs: &[std::net::IpAddr]) -> bool {
    addrs.iter().copied().any(is_fake_ip)
}

/// Returns true if any IP string (e.g. from `ConnReport.resolved`) is in `198.18.0.0/15` or `240.0.0.0/4`.
#[allow(dead_code)]
pub fn has_fake_ip_str(addrs: &[String]) -> bool {
    addrs
        .iter()
        .filter_map(|raw| raw.trim().parse::<std::net::IpAddr>().ok())
        .any(is_fake_ip)
}

/// Convenience helper reporting whether local routing/DNS indicates an active
/// Fake-IP TUN proxy (`198.18.0.0/15` or `240.0.0.0/4`).
#[allow(dead_code)]
pub fn detect_fake_ip_active() -> bool {
    detect().is_some_and(|egress| egress.fake_ip_active)
}

fn gateway_is_fake_ip(gateway: Option<&str>) -> bool {
    gateway
        .and_then(|g| g.trim().parse::<std::net::Ipv4Addr>().ok())
        .is_some_and(is_fake_ip_v4)
}

#[cfg(any(windows, test))]
fn has_explicit_fake_ip_route(routes: &[(std::net::Ipv4Addr, u8)]) -> bool {
    routes.iter().any(|&(dest, prefix_len)| {
        let [a, b, _, _] = dest.octets();
        let is_198_18 = a == 198 && (b & 0xFE) == 18 && prefix_len >= 15;
        let is_240 = a >= 240 && !dest.is_broadcast() && prefix_len >= 4;
        is_198_18 || is_240
    })
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn is_240_fake_ip_route_dest(dest: &str) -> bool {
    let host = dest.split('/').next().unwrap_or(dest).trim();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return ip.octets()[0] >= 240 && !ip.is_broadcast();
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let mut octets = Vec::with_capacity(parts.len());
    for part in parts {
        let Ok(value) = part.parse::<u8>() else {
            return false;
        };
        octets.push(value);
    }
    octets[0] >= 240 && octets != [255, 255, 255, 255]
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_fake_ip_route(route_output: &str) -> bool {
    for line in route_output.lines() {
        let trimmed = line.trim();
        if let Some(dest) = trimmed.strip_prefix("destination:") {
            let dest = dest.trim();
            if dest.starts_with("198.18.")
                || dest.starts_with("198.19.")
                || dest == "198.18"
                || dest == "198.19"
                || is_240_fake_ip_route_dest(dest)
            {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn macos_has_fake_ip_route() -> bool {
    ["198.18.0.1", "240.0.0.1"].into_iter().any(|probe| {
        crate::system::command::output("route", ["-n", "get", probe])
            .ok()
            .filter(|out| out.status.success())
            .is_some_and(|out| parse_macos_fake_ip_route(&String::from_utf8_lossy(&out.stdout)))
    })
}

#[cfg(any(target_os = "linux", test))]
fn parse_resolv_conf_has_fake_ip(content: &str) -> bool {
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut fields = line.split_whitespace();
        if fields.next() == Some("nameserver") {
            if let Some(ip) = fields
                .next()
                .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
            {
                if is_fake_ip_v4(ip) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_fake_ip_route(route_output: &str) -> bool {
    route_output.lines().map(str::trim).any(|line| {
        let first = line.split_whitespace().next().unwrap_or("");
        first.starts_with("198.18.")
            || first.starts_with("198.19.")
            || is_240_fake_ip_route_dest(first)
    })
}

#[cfg(target_os = "linux")]
fn linux_has_fake_ip_signal(gateway: Option<&str>) -> bool {
    if gateway_is_fake_ip(gateway) {
        return true;
    }
    if std::fs::read_to_string("/etc/resolv.conf")
        .ok()
        .is_some_and(|text| parse_resolv_conf_has_fake_ip(&text))
    {
        return true;
    }
    ["198.18.0.0/15", "240.0.0.0/4"].into_iter().any(|cidr| {
        crate::system::command::output("ip", ["route", "show", cidr])
            .ok()
            .filter(|out| out.status.success())
            .is_some_and(|out| parse_linux_fake_ip_route(&String::from_utf8_lossy(&out.stdout)))
    })
}

#[cfg(any(windows, test))]
const VPN_KEYWORDS: &[&str] = &[
    "wireguard",
    "wintun",
    "sing-tun",
    "throne",
    "clash",
    "mihomo",
    "meta",
    "hiddify",
    "amnezia",
    "redshield",
    "sota",
    "tap-windows",
    "tap-win",
    "openvpn",
    "tailscale",
    "globalprotect",
    "pangp",
    "anyconnect",
    "cisco",
    "zerotier",
    "hamachi",
    "radmin",
    "cloudflare",
    "warp",
    "nordlynx",
    "proton",
    "outline",
    "softether",
    "tun2socks",
];

#[cfg(any(windows, test))]
const LAN_OVERLAY_KEYWORDS: &[&str] = &[
    "tailscale",
    "zerotier",
    "hyper-v",
    "virtualbox",
    "vmware",
    "radmin",
    "hamachi",
];

#[cfg(any(windows, test))]
fn descr_is_vpn(descr: &str) -> bool {
    let d = descr.to_lowercase();
    VPN_KEYWORDS.iter().any(|k| d.contains(k))
}

#[cfg(any(windows, test))]
fn is_vpn_meta(ty: u32, descr: &str) -> bool {
    const IF_TYPE_PPP: u32 = 23;
    const IF_TYPE_TUNNEL: u32 = 131;
    const IF_TYPE_PROP_VIRTUAL: u32 = 53;
    ty == IF_TYPE_PPP
        || ty == IF_TYPE_TUNNEL
        || ty == IF_TYPE_PROP_VIRTUAL
        || descr_is_vpn(descr)
}

#[cfg(any(windows, test))]
fn is_non_overlay_vpn_meta(ty: u32, descr: &str) -> bool {
    if !is_vpn_meta(ty, descr) {
        return false;
    }
    let lower = descr.to_ascii_lowercase();
    !LAN_OVERLAY_KEYWORDS
        .iter()
        .any(|overlay| lower.contains(overlay))
}

#[cfg(target_os = "windows")]
fn if_entry_meta(if_index: u32) -> Option<(u32, String)> {
    #[repr(C)]
    struct MibIfRow {
        wsz_name: [u16; 256],
        dw_index: u32,
        dw_type: u32,
        dw_mtu: u32,
        dw_speed: u32,
        dw_phys_addr_len: u32,
        b_phys_addr: [u8; 8],
        dw_admin_status: u32,
        dw_oper_status: u32,
        dw_last_change: u32,
        dw_in_octets: u32,
        dw_in_ucast_pkts: u32,
        dw_in_nucast_pkts: u32,
        dw_in_discards: u32,
        dw_in_errors: u32,
        dw_in_unknown_protos: u32,
        dw_out_octets: u32,
        dw_out_ucast_pkts: u32,
        dw_out_nucast_pkts: u32,
        dw_out_discards: u32,
        dw_out_errors: u32,
        dw_out_qlen: u32,
        dw_descr_len: u32,
        b_descr: [u8; 256],
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetIfEntry(pIfRow: *mut MibIfRow) -> u32;
    }

    let mut row: MibIfRow = unsafe { std::mem::zeroed() };
    row.dw_index = if_index;
    if unsafe { GetIfEntry(&mut row) } != 0 {
        return None;
    }
    let n = (row.dw_descr_len as usize).min(row.b_descr.len());
    let descr = String::from_utf8_lossy(&row.b_descr[..n])
        .trim_end_matches('\0')
        .trim()
        .to_string();
    Some((row.dw_type, descr))
}

/// Adapter description fragments excluded from the physical route search.
/// Kept identical to the former `Get-NetAdapter` filters.
#[cfg(any(windows, test))]
const NON_PHYSICAL_DESCRIPTIONS: &[&str] = &[
    "wireguard",
    "tap",
    "wintun",
    "sing-tun",
    "throne",
    "clash",
    "mihomo",
    "meta",
    "hiddify",
    "amnezia",
    "redshield",
    "sota",
    "openvpn",
    "tailscale",
    "cisco",
    "globalprotect",
    "pangp",
    "zerotier",
    "hamachi",
    "radmin",
    "cloudflare",
    "warp",
    "nordlynx",
    "proton",
    "outline",
    "softether",
    "tun2socks",
    "hyper-v",
    "vmware",
    "virtualbox",
    "wsl",
];

#[cfg(any(windows, test))]
struct AdapterInfo {
    index: u32,
    up: bool,
    hardware: bool,
    description: String,
}

#[cfg(any(windows, test))]
struct DefaultRoute {
    index: u32,
    next_hop: std::net::Ipv4Addr,
    metric: u32,
}

/// The lowest-metric IPv4 default route with a gateway on an up, hardware,
/// non-tunnel adapter. Equal metrics keep the routing table order.
#[cfg(any(windows, test))]
fn pick_physical_route(adapters: &[AdapterInfo], routes: &[DefaultRoute]) -> Option<(u32, String)> {
    let physical = |index: u32| {
        adapters.iter().any(|adapter| {
            let description = adapter.description.to_lowercase();
            adapter.index == index
                && adapter.up
                && adapter.hardware
                && !NON_PHYSICAL_DESCRIPTIONS
                    .iter()
                    .any(|fragment| description.contains(fragment))
        })
    };
    routes
        .iter()
        .filter(|route| !route.next_hop.is_unspecified() && physical(route.index))
        .min_by_key(|route| route.metric)
        .map(|route| (route.index, route.next_hop.to_string()))
}

/// Native replacement for `Get-NetAdapter`/`Get-NetRoute`. The relay runs this
/// whenever a VPN owns the default route, so it must not start PowerShell.
#[cfg(windows)]
fn physical_default_route() -> Option<(u32, String)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, GetIpForwardTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
        MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    const HARDWARE_INTERFACE: u8 = 0b01;
    const FILTER_INTERFACE: u8 = 0b10;

    let mut adapters = Vec::new();
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>(),
            (*table).NumEntries as usize,
        );
        for row in rows {
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let length = row
                .Description
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(row.Description.len());
            adapters.push(AdapterInfo {
                index: row.InterfaceIndex,
                up: row.OperStatus == IfOperStatusUp,
                // NDIS filter instances repeat the adapter description.
                hardware: flags & HARDWARE_INTERFACE != 0 && flags & FILTER_INTERFACE == 0,
                description: String::from_utf16_lossy(&row.Description[..length]),
            });
        }
        FreeMibTable(table.cast());
    }

    let mut routes = Vec::new();
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        for row in rows {
            let prefix = &row.DestinationPrefix;
            if prefix.PrefixLength != 0
                || prefix.Prefix.si_family != AF_INET
                || prefix.Prefix.Ipv4.sin_addr.S_un.S_addr != 0
                || row.NextHop.si_family != AF_INET
            {
                continue;
            }
            routes.push(DefaultRoute {
                index: row.InterfaceIndex,
                next_hop: std::net::Ipv4Addr::from(
                    row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                ),
                metric: row.Metric,
            });
        }
        FreeMibTable(table.cast());
    }
    pick_physical_route(&adapters, &routes)
}

#[cfg(target_os = "windows")]
fn windows_has_fake_ip_route() -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut routes = Vec::new();
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return false;
        }
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        for row in rows {
            let prefix = &row.DestinationPrefix;
            if prefix.Prefix.si_family != AF_INET {
                continue;
            }
            let dest = std::net::Ipv4Addr::from(
                prefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            );
            routes.push((dest, prefix.PrefixLength));
        }
        FreeMibTable(table.cast());
    }
    has_explicit_fake_ip_route(&routes)
}

#[cfg(target_os = "windows")]
fn is_vpn_iface(if_index: u32) -> bool {
    match if_entry_meta(if_index) {
        Some((ty, descr)) => is_vpn_meta(ty, &descr),
        None => false,
    }
}

#[cfg(windows)]
pub(super) fn windows_ipv4_route(address: std::net::Ipv4Addr) -> Option<u32> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetBestInterface(address: u32, interface: *mut u32) -> u32;
    }
    let mut index = 0;
    let address = u32::from_ne_bytes(address.octets());
    (unsafe { GetBestInterface(address, &mut index) } == 0 && index != 0).then_some(index)
}

#[cfg(windows)]
fn is_non_overlay_vpn_iface(index: u32) -> bool {
    if_entry_meta(index).is_some_and(|(ty, descr)| is_non_overlay_vpn_meta(ty, &descr))
}

#[cfg(windows)]
pub(super) fn windows_route_is_vpn(address: std::net::Ipv4Addr) -> bool {
    windows_ipv4_route(address).is_some_and(is_non_overlay_vpn_iface)
}

#[cfg(windows)]
pub(super) fn windows_vpn_route() -> Option<u32> {
    // Look at the default internet path, rather than an installed adapter name.
    windows_ipv4_route([1, 1, 1, 1].into()).filter(|&index| is_non_overlay_vpn_iface(index))
}

/// Detects Linux TUN/TAP/WireGuard VPN interfaces by name prefix and sysfs
/// attributes (`tun_flags`, `type == 65534` / `ARPHRD_NONE`, and `DEVTYPE=wireguard`)
/// so non-standard names such as `Meta`, `throne-tun`, `singbox`, and `mihomo`
/// are recognized (#75, #94).
#[cfg(any(target_os = "linux", test))]
fn is_linux_vpn_iface_in(sys_net_root: &std::path::Path, if_name: &str) -> bool {
    if if_name.is_empty() {
        return false;
    }
    if if_name.starts_with("tun")
        || if_name.starts_with("tap")
        || if_name.starts_with("wg")
        || if_name.starts_with("ppp")
        || if_name.starts_with("utun")
    {
        return true;
    }
    if if_name == "." || if_name == ".." || if_name.contains('/') || if_name.contains('\\') {
        return false;
    }
    let iface_dir = sys_net_root.join(if_name);
    if iface_dir.join("tun_flags").exists() {
        return true;
    }
    // ARPHRD_NONE (65534) is assigned to layer-3 TUN and WireGuard devices.
    if std::fs::read_to_string(iface_dir.join("type"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        == Some(65534)
    {
        return true;
    }
    if std::fs::read_to_string(iface_dir.join("uevent"))
        .ok()
        .is_some_and(|text| {
            text.lines()
                .any(|line| line.trim().eq_ignore_ascii_case("DEVTYPE=wireguard"))
        })
    {
        return true;
    }
    false
}

#[cfg(target_os = "linux")]
fn is_linux_vpn_iface(if_name: &str) -> bool {
    is_linux_vpn_iface_in(std::path::Path::new("/sys/class/net"), if_name)
}

#[cfg(any(target_os = "linux", test))]
fn resolve_linux_egress(
    route_if_index: u32,
    route_gateway: Option<String>,
    route_is_vpn: bool,
    phys_gw: Option<(u32, String)>,
    fake_ip_active: bool,
) -> Option<Egress> {
    if route_is_vpn {
        if let Some((phys, gw)) = phys_gw {
            return Some(Egress {
                if_index: phys,
                gateway: Some(gw),
                vpn_active: true,
                fake_ip_active,
            });
        }
    }
    if route_if_index > 0 {
        let gateway = route_gateway.or_else(|| phys_gw.map(|(_, g)| g));
        return Some(Egress {
            if_index: route_if_index,
            gateway,
            vpn_active: route_is_vpn,
            fake_ip_active,
        });
    }
    phys_gw.map(|(phys, gw)| Egress {
        if_index: phys,
        gateway: Some(gw),
        vpn_active: false,
        fake_ip_active,
    })
}

/// Physical default route (skips VPN adapters). Used for pinning Xbox-DNS /32 routes.
#[cfg(not(target_os = "macos"))]
pub fn detect_physical() -> Option<(u32, String)> {
    #[cfg(target_os = "windows")]
    {
        let native = {
            #[repr(C)]
            struct MibIpForwardRow {
                dw_forward_dest: u32,
                dw_forward_mask: u32,
                dw_forward_policy: u32,
                dw_forward_next_hop: u32,
                dw_forward_if_index: u32,
                dw_forward_type: u32,
                dw_forward_proto: u32,
                dw_forward_age: u32,
                dw_forward_next_hop_as: u32,
                dw_forward_metric1: u32,
                dw_forward_metric2: u32,
                dw_forward_metric3: u32,
                dw_forward_metric4: u32,
                dw_forward_metric5: u32,
            }
            #[link(name = "iphlpapi")]
            extern "system" {
                fn GetBestRoute(
                    dwDestAddr: u32,
                    dwSourceAddr: u32,
                    pBestRoute: *mut MibIpForwardRow,
                ) -> u32;
            }
            let mut row: MibIpForwardRow = unsafe { std::mem::zeroed() };
            let dest: u32 = u32::from_ne_bytes([8, 8, 8, 8]);
            if unsafe { GetBestRoute(dest, 0, &mut row) } == 0
                && !is_vpn_iface(row.dw_forward_if_index)
            {
                let gw = row.dw_forward_next_hop.to_ne_bytes();
                if gw != [0, 0, 0, 0] {
                    Some((
                        row.dw_forward_if_index,
                        format!("{}.{}.{}.{}", gw[0], gw[1], gw[2], gw[3]),
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if native.is_some() {
            return native;
        }

        if let Some(found) = physical_default_route() {
            return Some(found);
        }

        #[repr(C)]
        struct MibIpForwardRow {
            dw_forward_dest: u32,
            dw_forward_mask: u32,
            dw_forward_policy: u32,
            dw_forward_next_hop: u32,
            dw_forward_if_index: u32,
            dw_forward_type: u32,
            dw_forward_proto: u32,
            dw_forward_age: u32,
            dw_forward_next_hop_as: u32,
            dw_forward_metric1: u32,
            dw_forward_metric2: u32,
            dw_forward_metric3: u32,
            dw_forward_metric4: u32,
            dw_forward_metric5: u32,
        }
        #[link(name = "iphlpapi")]
        extern "system" {
            fn GetBestRoute(
                dwDestAddr: u32,
                dwSourceAddr: u32,
                pBestRoute: *mut MibIpForwardRow,
            ) -> u32;
        }
        let mut row: MibIpForwardRow = unsafe { std::mem::zeroed() };
        let dest: u32 = u32::from_ne_bytes([8, 8, 8, 8]);
        if unsafe { GetBestRoute(dest, 0, &mut row) } != 0 {
            return None;
        }
        if is_vpn_iface(row.dw_forward_if_index) {
            return None;
        }
        let gw = row.dw_forward_next_hop.to_ne_bytes();
        if gw == [0, 0, 0, 0] {
            return None;
        }
        Some((
            row.dw_forward_if_index,
            format!("{}.{}.{}.{}", gw[0], gw[1], gw[2], gw[3]),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let out = crate::system::command::output("route", ["-n", "get", "8.8.8.8"]).ok()?;
        if !out.status.success() {
            return None;
        }
        let txt = String::from_utf8_lossy(&out.stdout);
        let mut if_name = String::new();
        let mut gateway = String::new();
        for line in txt.lines() {
            let l = line.trim();
            if l.starts_with("interface:") {
                if_name = l.trim_start_matches("interface:").trim().to_string();
            }
            if l.starts_with("gateway:") {
                gateway = l.trim_start_matches("gateway:").trim().to_string();
            }
        }
        if if_name.is_empty() || if_name.starts_with("utun") || if_name.starts_with("ppp") {
            return None;
        }
        let idx = unsafe {
            let c_name = std::ffi::CString::new(if_name.as_str()).ok()?;
            libc::if_nametoindex(c_name.as_ptr())
        };
        if idx > 0 && !gateway.is_empty() {
            Some((idx, gateway))
        } else {
            None
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = crate::system::command::output("ip", ["route", "show", "default"]) {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout);
                for line in txt.lines() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    let mut if_name = "";
                    let mut gateway = "";
                    for i in 0..parts.len() {
                        if parts[i] == "dev" && i + 1 < parts.len() {
                            if_name = parts[i + 1];
                        } else if parts[i] == "via" && i + 1 < parts.len() {
                            gateway = parts[i + 1];
                        }
                    }
                    if !if_name.is_empty() && !is_linux_vpn_iface(if_name) {
                        let idx = unsafe {
                            let c_name = std::ffi::CString::new(if_name).ok()?;
                            libc::if_nametoindex(c_name.as_ptr())
                        };
                        if idx > 0 && !gateway.is_empty() {
                            return Some((idx, gateway.to_string()));
                        }
                    }
                }
            }
        }
        None
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    None
}

pub fn detect() -> Option<Egress> {
    #[cfg(target_os = "windows")]
    {
        let if_index = windows_ipv4_route([8, 8, 8, 8].into()).unwrap_or(0);
        let default_vpn = if_index > 0 && is_non_overlay_vpn_iface(if_index);
        let fake_ip_route = windows_has_fake_ip_route();

        if let Some((phys, gw)) = detect_physical() {
            let fake_ip_active = fake_ip_route || gateway_is_fake_ip(Some(&gw));
            return Some(Egress {
                if_index: phys,
                gateway: Some(gw),
                vpn_active: default_vpn && phys != if_index,
                fake_ip_active,
            });
        }

        if if_index > 0 {
            return Some(Egress {
                if_index,
                gateway: None,
                vpn_active: default_vpn,
                fake_ip_active: fake_ip_route,
            });
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        // A VPN can install /1 routes while leaving the physical default intact.
        let out = crate::system::command::output("route", ["-n", "get", "8.8.8.8"]).ok()?;
        if !out.status.success() {
            return None;
        }
        let txt = String::from_utf8_lossy(&out.stdout);

        let mut if_name = String::new();
        let mut gateway = String::new();
        for line in txt.lines() {
            let l = line.trim();
            if l.starts_with("interface:") {
                if_name = l.trim_start_matches("interface:").trim().to_string();
            }
            if l.starts_with("gateway:") {
                gateway = l.trim_start_matches("gateway:").trim().to_string();
            }
        }

        if if_name.is_empty() {
            return None;
        }

        let vpn = if_name.starts_with("utun") || if_name.starts_with("ppp");
        let gw_opt = (!gateway.is_empty()).then_some(gateway);
        let fake_ip_active = gateway_is_fake_ip(gw_opt.as_deref()) || macos_has_fake_ip_route();
        let idx = unsafe {
            let c_name = std::ffi::CString::new(if_name.as_str()).ok()?;
            libc::if_nametoindex(c_name.as_ptr())
        };

        if idx > 0 {
            Some(Egress {
                if_index: idx,
                gateway: gw_opt,
                vpn_active: vpn,
                fake_ip_active,
            })
        } else {
            None
        }
    }

    #[cfg(target_os = "linux")]
    {
        let phys_gw = detect_physical();
        if let Ok(out) = crate::system::command::output("ip", ["route", "get", "8.8.8.8"]) {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout);
                let mut if_name = String::new();
                let mut gateway = String::new();
                let parts: Vec<&str> = txt.split_whitespace().collect();
                for i in 0..parts.len() {
                    if parts[i] == "dev" && i + 1 < parts.len() {
                        if_name = parts[i + 1].to_string();
                    } else if parts[i] == "via" && i + 1 < parts.len() {
                        gateway = parts[i + 1].to_string();
                    }
                }
                if !if_name.is_empty() {
                    let vpn = is_linux_vpn_iface(&if_name);
                    let idx = std::ffi::CString::new(if_name.as_str())
                        .ok()
                        .map(|c_name| unsafe { libc::if_nametoindex(c_name.as_ptr()) })
                        .unwrap_or(0);
                    let gw = (!gateway.is_empty()).then_some(gateway);
                    let fake_ip = linux_has_fake_ip_signal(gw.as_deref());
                    return resolve_linux_egress(idx, gw, vpn, phys_gw, fake_ip);
                }
            }
        }
        let fake_ip = linux_has_fake_ip_signal(phys_gw.as_ref().map(|(_, g)| g.as_str()));
        resolve_linux_egress(0, None, false, phys_gw, fake_ip)
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(index: u32, description: &str) -> AdapterInfo {
        AdapterInfo {
            index,
            up: true,
            hardware: true,
            description: description.into(),
        }
    }

    fn route(index: u32, next_hop: [u8; 4], metric: u32) -> DefaultRoute {
        DefaultRoute {
            index,
            next_hop: next_hop.into(),
            metric,
        }
    }

    #[test]
    fn physical_route_skips_tunnels_virtual_and_down_adapters() {
        let mut down = adapter(4, "Intel(R) Ethernet Connection");
        down.up = false;
        let mut software = adapter(5, "Microsoft Loopback Adapter");
        software.hardware = false;
        let adapters = [
            adapter(7, "Realtek PCIe GbE Family Controller"),
            adapter(9, "Intel(R) Wi-Fi 6 AX201 160MHz"),
            adapter(11, "WireGuard Tunnel"),
            adapter(12, "Hyper-V Virtual Ethernet Adapter"),
            down,
            software,
        ];
        let routes = [
            route(11, [10, 0, 0, 1], 0),
            route(12, [172, 16, 0, 1], 1),
            route(4, [192, 168, 0, 1], 2),
            route(5, [192, 168, 5, 1], 3),
            route(9, [0, 0, 0, 0], 5),
            route(9, [192, 168, 1, 1], 35),
            route(7, [192, 168, 2, 1], 25),
        ];
        assert_eq!(
            pick_physical_route(&adapters, &routes),
            Some((7, "192.168.2.1".into()))
        );
        assert_eq!(pick_physical_route(&adapters, &routes[..5]), None);
    }

    #[test]
    fn equal_metrics_keep_routing_table_order() {
        let adapters = [adapter(3, "Ethernet"), adapter(8, "Wi-Fi")];
        let routes = [route(8, [192, 168, 1, 1], 10), route(3, [10, 1, 1, 1], 10)];
        assert_eq!(
            pick_physical_route(&adapters, &routes),
            Some((8, "192.168.1.1".into()))
        );
    }

    #[test]
    fn linux_vpn_detection_recognizes_tun_flags_arphrd_none_and_wireguard_uevent() {
        let sys_net = tempfile::tempdir().unwrap();
        let make = |name: &str, files: &[(&str, &str)]| {
            let dir = sys_net.path().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            for (file, body) in files {
                std::fs::write(dir.join(file), body).unwrap();
            }
        };

        make("Meta", &[("tun_flags", "0x1001\n"), ("type", "65534\n")]);
        make("throne-tun", &[("tun_flags", "0x1001\n")]);
        make("singbox", &[("type", "65534\n")]);
        make(
            "mihomo",
            &[("tun_flags", "0x1001\n"), ("uevent", "INTERFACE=mihomo\n")],
        );
        make(
            "amnezia0",
            &[
                ("type", "1\n"),
                ("uevent", "DEVTYPE=wireguard\nINTERFACE=amnezia0\n"),
            ],
        );
        make("ens18", &[("type", "1\n"), ("uevent", "INTERFACE=ens18\n")]);
        make(
            "agtest0",
            &[("type", "1\n"), ("uevent", "INTERFACE=agtest0\n")],
        );

        for vpn in [
            "Meta",
            "throne-tun",
            "singbox",
            "mihomo",
            "amnezia0",
            "tun0",
            "tap0",
            "wg0",
            "ppp0",
            "utun4",
        ] {
            assert!(is_linux_vpn_iface_in(sys_net.path(), vpn), "{vpn}");
        }
        for physical in ["ens18", "agtest0", "wlan0", "", "..", "Meta/.."] {
            assert!(
                !is_linux_vpn_iface_in(sys_net.path(), physical),
                "{physical}"
            );
        }
    }

    #[test]
    fn linux_egress_prefers_physical_route_when_tun_vpn_owns_default_route() {
        // Clash Meta / Throne TUN owns 8.8.8.8 while ens18 (index 2) has physical gateway.
        let egress =
            resolve_linux_egress(9, None, true, Some((2, "192.168.1.1".into())), true).unwrap();
        assert_eq!(egress.if_index, 2);
        assert_eq!(egress.gateway.as_deref(), Some("192.168.1.1"));
        assert!(egress.vpn_active);
        assert!(egress.fake_ip_active);

        // TUN owns default route with no separate physical default route.
        let tun_only = resolve_linux_egress(9, None, true, None, false).unwrap();
        assert_eq!(tun_only.if_index, 9);
        assert_eq!(tun_only.gateway, None);
        assert!(tun_only.vpn_active);
        assert!(!tun_only.fake_ip_active);

        // Normal non-VPN interface (e.g. ens18 or dummy agtest0 in Linux runtime test).
        let direct = resolve_linux_egress(
            5,
            Some("10.0.0.1".into()),
            false,
            Some((5, "10.0.0.1".into())),
            false,
        )
        .unwrap();
        assert_eq!(direct.if_index, 5);
        assert_eq!(direct.gateway.as_deref(), Some("10.0.0.1"));
        assert!(!direct.vpn_active);
        assert!(!direct.fake_ip_active);
    }

    #[test]
    fn windows_vpn_keywords_are_deduplicated_and_exclude_radmin_hamachi_overlays() {
        let mut unique = std::collections::HashSet::new();
        for &kw in VPN_KEYWORDS {
            assert!(unique.insert(kw), "duplicate VPN keyword: {kw}");
        }

        const IF_TYPE_ETHERNET: u32 = 6;
        const IF_TYPE_PROP_VIRTUAL: u32 = 53;
        for vpn_descr in [
            "Clash Meta Tunnel",
            "Mihomo Virtual Adapter",
            "Meta TUN",
            "Hiddify Tunnel",
            "AmneziaWG Tunnel",
            "RedShield VPN Adapter",
            "Sota VPN",
            "Wintun Userspace Tunnel",
        ] {
            assert!(
                is_non_overlay_vpn_meta(IF_TYPE_ETHERNET, vpn_descr),
                "expected VPN detection for {vpn_descr}"
            );
        }

        // LAN overlay adapters (Radmin 26.0.0.1, Hamachi 25.0.0.1, Tailscale, ZeroTier)
        // must NOT be treated as internet VPNs (#55, #57, #85).
        for overlay in [
            "Radmin VPN",
            "Famatech Radmin VPN Ethernet Adapter",
            "LogMeIn Hamachi Virtual Ethernet Adapter",
            "Tailscale Tunnel",
            "ZeroTier One Virtual Port",
            "Hyper-V Virtual Ethernet Adapter",
        ] {
            assert!(
                !is_non_overlay_vpn_meta(IF_TYPE_PROP_VIRTUAL, overlay),
                "LAN overlay must be excluded: {overlay}"
            );
            assert!(
                !is_non_overlay_vpn_meta(IF_TYPE_ETHERNET, overlay),
                "LAN overlay must be excluded: {overlay}"
            );
        }
    }

    #[test]
    fn fake_ip_detection_covers_rfc2544_and_240_0_0_0_slash_4_ranges() {
        use std::net::{IpAddr, Ipv4Addr};
        for fake in [
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 18, 0, 2),
            Ipv4Addr::new(198, 18, 255, 255),
            Ipv4Addr::new(198, 19, 0, 0),
            Ipv4Addr::new(198, 19, 123, 45),
            Ipv4Addr::new(198, 19, 255, 254),
            Ipv4Addr::new(198, 19, 255, 255),
            Ipv4Addr::new(240, 0, 0, 0),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(240, 1, 1, 1),
            Ipv4Addr::new(255, 255, 255, 254),
        ] {
            assert!(is_fake_ip_v4(fake), "{fake}");
            assert!(is_fake_ip(IpAddr::V4(fake)), "{fake}");
        }
        for normal in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(198, 17, 255, 255),
            Ipv4Addr::new(198, 20, 0, 0),
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(45, 131, 64, 204),
            Ipv4Addr::new(127, 0, 0, 53),
            Ipv4Addr::new(239, 255, 255, 255),
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            assert!(!is_fake_ip_v4(normal), "{normal}");
            assert!(!is_fake_ip(IpAddr::V4(normal)), "{normal}");
        }
        assert!(has_fake_ip_str(&[
            "45.131.64.204".into(),
            "198.18.0.42".into()
        ]));
        assert!(has_fake_ip_str(&[
            "45.131.64.204".into(),
            "240.1.1.1".into()
        ]));
        assert!(!has_fake_ip_str(&[
            "45.131.64.204".into(),
            "255.255.255.255".into(),
            "::1".into()
        ]));
        assert!(has_explicit_fake_ip_route(&[
            (Ipv4Addr::new(0, 0, 0, 0), 0),
            (Ipv4Addr::new(198, 18, 0, 0), 15),
        ]));
        assert!(has_explicit_fake_ip_route(&[
            (Ipv4Addr::new(0, 0, 0, 0), 0),
            (Ipv4Addr::new(240, 0, 0, 0), 4),
        ]));
        assert!(!has_explicit_fake_ip_route(&[
            (Ipv4Addr::new(0, 0, 0, 0), 0),
            (Ipv4Addr::new(192, 168, 1, 0), 24),
            (Ipv4Addr::new(224, 0, 0, 0), 4),
            (Ipv4Addr::new(255, 255, 255, 255), 32),
        ]));
        assert!(parse_macos_fake_ip_route(
            "   route to: 198.18.0.1\ndestination: 198.18.0.0\n  interface: utun8\n"
        ));
        assert!(parse_macos_fake_ip_route(
            "   route to: 240.0.0.1\ndestination: 240.0.0.0\n  interface: utun8\n"
        ));
        assert!(parse_macos_fake_ip_route(
            "   route to: 240.0.0.1\ndestination: 240\n  interface: utun8\n"
        ));
        assert!(!parse_macos_fake_ip_route(
            "   route to: 198.18.0.1\ndestination: default\n  interface: en0\n"
        ));
        assert!(!parse_macos_fake_ip_route(
            "   route to: 255.255.255.255\ndestination: 255.255.255.255\n  interface: en0\n"
        ));
        assert!(parse_resolv_conf_has_fake_ip("# Clash\nnameserver 198.18.0.2\n"));
        assert!(parse_resolv_conf_has_fake_ip("# Sing-box\nnameserver 240.0.0.1\n"));
        assert!(!parse_resolv_conf_has_fake_ip("nameserver 127.0.0.53\n"));
        assert!(parse_linux_fake_ip_route("198.18.0.0/15 dev Meta scope link\n"));
        assert!(parse_linux_fake_ip_route("240.0.0.0/4 dev singbox scope link\n"));
        assert!(!parse_linux_fake_ip_route("default via 192.168.1.1 dev ens18\n"));
        assert!(!parse_linux_fake_ip_route("255.255.255.255 dev eth0 scope link\n"));
    }
}
