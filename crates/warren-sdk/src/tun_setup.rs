//! Privileged device setup for the experimental `start_tun_multihop` datapath.
//!
//! This is the small, genuinely SDK-specific glue that the routing/killswitch/DNS
//! single-home (`warrenguard-route-split` + `warrenguard-killswitch-os`) does not
//! cover: bringing up and addressing the freshly opened raw TUN device, and (on
//! macOS) installing the carrier host-route escape. Ported from the deleted
//! in-tree `plan`/`apply` glue. The app opens and addresses its device
//! through talpid instead, so this bring-up has no engine home; the routing,
//! killswitch and DNS policy it composes are all in the shared engine crates.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
// `IpAddr` is only spelled by the macOS carrier host-route helpers below (the
// exit endpoint); on Linux the datapath addresses with Ipv4Addr/Ipv6Addr only,
// so an unconditional import would be unused there (`-D warnings`).
#[cfg(target_os = "macos")]
use std::net::IpAddr;
use std::process::{Command, Stdio};

/// The name a Linux TUN device is opened under when the caller names none.
/// Linux binds the device to the name asked for, and the kernel's own pick for
/// an empty one is never read back, so the address, the routes and the
/// killswitch that follow would name no device.
#[cfg(target_os = "linux")]
pub(crate) const DEFAULT_LINUX_TUN_NAME: &str = "warrensdk0";

/// The name to open a Linux TUN device under: `requested`, or
/// [`DEFAULT_LINUX_TUN_NAME`] when it is empty.
#[cfg(target_os = "linux")]
pub(crate) fn linux_tun_name(requested: &str) -> &str {
    if requested.is_empty() {
        DEFAULT_LINUX_TUN_NAME
    } else {
        requested
    }
}

/// Runs `argv`, mapping a non-zero exit to an error. The child's stdout/stderr
/// are discarded: success is read from the exit status, and an inherited pipe
/// that is no longer drained would kill the child with SIGPIPE when it writes.
///
/// # Errors
///
/// The spawn error, or [`io::ErrorKind::Other`] if the command exits non-zero.
fn run(argv: &[String]) -> io::Result<()> {
    // An empty argv is a caller bug, but must surface as a recoverable error
    // rather than a panic mid-setup or mid-teardown.
    let program = argv
        .first()
        .ok_or_else(|| io::Error::other("empty command argv"))?;
    let status = Command::new(program)
        .args(&argv[1..])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{program} exited with {status}")))
    }
}

/// macOS: the `ifconfig` argv that addresses the point-to-point `utun` and brings
/// it up BEFORE routing. `utun` is point-to-point, so the peer is the in-tunnel
/// gateway (`warrenguard_config::TUNNEL_GATEWAY_IP`). Pure (no exec); unit-tested.
#[cfg(target_os = "macos")]
#[must_use]
fn interface_up_argv_macos(
    dev: &str,
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    mtu: u16,
) -> Vec<Vec<String>> {
    let gateway = warrenguard_config::TUNNEL_GATEWAY_IP;
    let mut cmds = vec![vec![
        "ifconfig".to_owned(),
        dev.to_owned(),
        "inet".to_owned(),
        ipv4.to_string(),
        gateway.to_string(),
        "mtu".to_owned(),
        mtu.to_string(),
        "up".to_owned(),
    ]];
    if let Some(v6) = ipv6 {
        cmds.push(vec![
            "ifconfig".to_owned(),
            dev.to_owned(),
            "inet6".to_owned(),
            format!("{v6}/128"),
        ]);
    }
    cmds
}

/// Linux: the `ip` argv that addresses the device, sets its MTU, and brings it up
/// BEFORE routing (a freshly opened TUN is down and unaddressed). Pure (no exec);
/// unit-tested.
#[cfg(target_os = "linux")]
#[must_use]
fn interface_up_argv_linux(
    dev: &str,
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    mtu: u16,
) -> Vec<Vec<String>> {
    let mut cmds = vec![vec![
        "ip".to_owned(),
        "addr".to_owned(),
        "add".to_owned(),
        format!("{ipv4}/32"),
        "dev".to_owned(),
        dev.to_owned(),
    ]];
    if let Some(v6) = ipv6 {
        cmds.push(vec![
            "ip".to_owned(),
            "-6".to_owned(),
            "addr".to_owned(),
            "add".to_owned(),
            format!("{v6}/128"),
            "dev".to_owned(),
            dev.to_owned(),
        ]);
    }
    cmds.push(vec![
        "ip".to_owned(),
        "link".to_owned(),
        "set".to_owned(),
        "dev".to_owned(),
        dev.to_owned(),
        "mtu".to_owned(),
        mtu.to_string(),
    ]);
    cmds.push(vec![
        "ip".to_owned(),
        "link".to_owned(),
        "set".to_owned(),
        "dev".to_owned(),
        dev.to_owned(),
        "up".to_owned(),
    ]);
    cmds
}

/// Bring up and address the freshly opened TUN `dev` with the exit-assigned
/// tunnel address(es) and `mtu`, BEFORE any routing is installed (a fresh device
/// is down, so routes via it do nothing until this runs).
///
/// # Errors
///
/// The first `ifconfig` (macOS) / `ip` (Linux) invocation that fails.
pub(crate) fn configure_interface(
    dev: &str,
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    mtu: u16,
) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let cmds = interface_up_argv_macos(dev, ipv4, ipv6, mtu);
    #[cfg(target_os = "linux")]
    let cmds = interface_up_argv_linux(dev, ipv4, ipv6, mtu);
    for argv in cmds {
        run(&argv)?;
    }
    Ok(())
}

/// macOS `route` argv to install the carrier host-route escape: send traffic to
/// the exit endpoint via the physical `gateway`, so the split-default `/1` capture
/// (route-split) does not loop the tunnel's own unbound carrier socket back into
/// the tunnel. Pure (no exec); unit-tested.
#[cfg(target_os = "macos")]
#[must_use]
fn carrier_route_add_argv_macos(exit_ip: IpAddr, gateway: &str) -> Vec<String> {
    vec![
        "route".to_owned(),
        "-n".to_owned(),
        "add".to_owned(),
        "-host".to_owned(),
        exit_ip.to_string(),
        gateway.to_owned(),
    ]
}

/// macOS `route` argv to delete the carrier host-route escape installed by
/// [`carrier_route_add_argv_macos`]. Pure (no exec); unit-tested.
#[cfg(target_os = "macos")]
#[must_use]
fn carrier_route_del_argv_macos(exit_ip: IpAddr) -> Vec<String> {
    vec![
        "route".to_owned(),
        "-n".to_owned(),
        "delete".to_owned(),
        "-host".to_owned(),
        exit_ip.to_string(),
    ]
}

/// macOS: discover the physical default gateway (`route -n get default`) to pin
/// the carrier host-route escape to. Resolved BEFORE the split-default capture is
/// installed (afterwards `route get default` would resolve to the tunnel).
///
/// # Errors
///
/// [`io::ErrorKind::Other`] if `route` fails or the output has no gateway.
#[cfg(target_os = "macos")]
pub(crate) fn discover_physical_gateway_macos() -> io::Result<String> {
    let out = Command::new("route")
        .args(["-n", "get", "default"])
        .stderr(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other("route -n get default failed"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    warrenguard_route_split::default_route_split_macos::parse_default_gateway(&text)
        .ok_or_else(|| io::Error::other("no physical default gateway found"))
}

/// macOS: install the carrier host-route escape (delete any stale one first so
/// the add is idempotent after a dirty exit).
///
/// # Errors
///
/// The `route add` invocation if it fails for a reason other than a pre-existing
/// route (which is tolerated by deleting first).
#[cfg(target_os = "macos")]
pub(crate) fn add_carrier_host_route_macos(exit_ip: IpAddr, gateway: &str) -> io::Result<()> {
    let _ = run(&carrier_route_del_argv_macos(exit_ip));
    run(&carrier_route_add_argv_macos(exit_ip, gateway))
}

/// macOS: remove the carrier host-route escape. Best-effort (a route already gone
/// on teardown is not an error), so it is safe to call from `Drop`.
#[cfg(target_os = "macos")]
pub(crate) fn del_carrier_host_route_macos(exit_ip: IpAddr) {
    let _ = run(&carrier_route_del_argv_macos(exit_ip));
}

/// What one epoch of a supervised TUN datapath assigned its device: the inner
/// addresses the exit handed out and the packet budget of the session's path.
/// No `Debug`: the addresses identify the client at its exit.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Assigned {
    pub(crate) ipv4: Ipv4Addr,
    pub(crate) ipv6: Option<Ipv6Addr>,
    pub(crate) mtu: u16,
}

/// The commands that move the device `dev` from the assignment of the last
/// epoch (`None` for the first one, which brings the device up) to `to`.
/// A changed address is added before the old one is deleted, so the device
/// is never without one; a changed budget sets the MTU, and a change of
/// budget alone touches nothing but the MTU. Other platforms issue nothing
/// here. Pure (no exec); unit-tested.
pub(crate) fn readdress_argv(dev: &str, from: Option<Assigned>, to: Assigned) -> Vec<Vec<String>> {
    let Some(from) = from else {
        #[cfg(target_os = "macos")]
        return interface_up_argv_macos(dev, to.ipv4, to.ipv6, to.mtu);
        #[cfg(target_os = "linux")]
        return interface_up_argv_linux(dev, to.ipv4, to.ipv6, to.mtu);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        return Vec::new();
    };
    let argv = |parts: &[&str]| parts.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
    let mut cmds = Vec::new();
    #[cfg(target_os = "macos")]
    {
        let mtu = to.mtu.to_string();
        if from.ipv4 != to.ipv4 {
            // `ifconfig ... inet` without `alias` replaces the utun's address.
            let gateway = warrenguard_config::TUNNEL_GATEWAY_IP.to_string();
            let v4 = to.ipv4.to_string();
            cmds.push(argv(&[
                "ifconfig", dev, "inet", &v4, &gateway, "mtu", &mtu, "up",
            ]));
        } else if from.mtu != to.mtu {
            // The address stays: setting it again would replace it for a
            // change that concerns the packet size alone.
            cmds.push(argv(&["ifconfig", dev, "mtu", &mtu]));
        }
        if from.ipv6 != to.ipv6 {
            if let Some(v6) = to.ipv6 {
                cmds.push(argv(&["ifconfig", dev, "inet6", &format!("{v6}/128")]));
            }
            if let Some(old) = from.ipv6 {
                cmds.push(argv(&[
                    "ifconfig",
                    dev,
                    "inet6",
                    &old.to_string(),
                    "delete",
                ]));
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (dev, from, to, argv);
    #[cfg(target_os = "linux")]
    {
        if from.ipv4 != to.ipv4 {
            cmds.push(argv(&[
                "ip",
                "addr",
                "add",
                &format!("{}/32", to.ipv4),
                "dev",
                dev,
            ]));
            cmds.push(argv(&[
                "ip",
                "addr",
                "del",
                &format!("{}/32", from.ipv4),
                "dev",
                dev,
            ]));
        }
        if from.ipv6 != to.ipv6 {
            if let Some(v6) = to.ipv6 {
                cmds.push(argv(&[
                    "ip",
                    "-6",
                    "addr",
                    "add",
                    &format!("{v6}/128"),
                    "dev",
                    dev,
                ]));
            }
            if let Some(old) = from.ipv6 {
                cmds.push(argv(&[
                    "ip",
                    "-6",
                    "addr",
                    "del",
                    &format!("{old}/128"),
                    "dev",
                    dev,
                ]));
            }
        }
        if from.mtu != to.mtu {
            cmds.push(argv(&[
                "ip",
                "link",
                "set",
                "dev",
                dev,
                "mtu",
                &to.mtu.to_string(),
            ]));
        }
    }
    cmds
}

/// Runs [`readdress_argv`] for `dev`, stopping at the first command that fails.
///
/// # Errors
///
/// The first `ip` (Linux) / `ifconfig` (macOS) invocation that fails.
pub(crate) fn readdress(dev: &str, from: Option<Assigned>, to: Assigned) -> io::Result<()> {
    for argv in readdress_argv(dev, from, to) {
        run(&argv)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn assigned(v4: [u8; 4], v6: Option<&str>, mtu: u16) -> Assigned {
        Assigned {
            ipv4: std::net::Ipv4Addr::from(v4),
            ipv6: v6.map(|s| s.parse().unwrap()),
            mtu,
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn joined(cmds: Vec<Vec<String>>) -> Vec<String> {
        cmds.into_iter().map(|c| c.join(" ")).collect()
    }

    /// An exit that restarts hands the client a new inner address: the
    /// device takes the new one before it drops the old one, so it is never
    /// left without an address, and nothing else is touched.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_new_assignment_is_added_before_the_old_one_goes_on_linux() {
        let old = assigned([10, 66, 0, 2], Some("fd66::2"), 1280);
        let new = assigned([10, 66, 0, 7], Some("fd66::7"), 1280);
        assert_eq!(
            joined(readdress_argv("warrensdk0", Some(old), new)),
            [
                "ip addr add 10.66.0.7/32 dev warrensdk0",
                "ip addr del 10.66.0.2/32 dev warrensdk0",
                "ip -6 addr add fd66::7/128 dev warrensdk0",
                "ip -6 addr del fd66::2/128 dev warrensdk0",
            ]
        );
        assert!(
            readdress_argv("warrensdk0", Some(new), new).is_empty(),
            "the same assignment again changes nothing"
        );
    }

    /// Two epochs can ride carriers of different packet budgets (UDP, then
    /// the TLS-over-TCP carrier, whose budget is smaller): the device's MTU
    /// follows each epoch, so the OS sizes its packets for the path in use.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_device_mtu_follows_the_epochs_budget_on_linux() {
        let udp = assigned([10, 66, 0, 2], None, 1280);
        let carrier = assigned([10, 66, 0, 2], None, 1048);
        assert_eq!(
            joined(readdress_argv("warrensdk0", Some(udp), carrier)),
            ["ip link set dev warrensdk0 mtu 1048"]
        );
        assert_eq!(
            joined(readdress_argv("warrensdk0", None, udp)),
            [
                "ip addr add 10.66.0.2/32 dev warrensdk0",
                "ip link set dev warrensdk0 mtu 1280",
                "ip link set dev warrensdk0 up",
            ],
            "the first epoch brings the device up as the unsupervised datapath does"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_new_assignment_replaces_the_utun_address_on_macos() {
        let old = assigned([10, 66, 0, 2], Some("fd66::2"), 1280);
        let new = assigned([10, 66, 0, 7], Some("fd66::7"), 1048);
        let peer = warrenguard_config::TUNNEL_GATEWAY_IP.to_string();
        assert_eq!(
            joined(readdress_argv("utun7", Some(old), new)),
            [
                ["ifconfig utun7 inet 10.66.0.7", &peer, "mtu 1048 up"].join(" "),
                "ifconfig utun7 inet6 fd66::7/128".to_owned(),
                "ifconfig utun7 inet6 fd66::2 delete".to_owned(),
            ]
        );
    }

    /// A redial to the same exit hands the same addresses back and often a
    /// path budget of another size: only the MTU moves. Setting the utun's
    /// address again deletes it first, and with it the interface and peer
    /// routes, for a change that concerns the packet size alone.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_budget_change_alone_sets_only_the_utun_mtu_on_macos() {
        let before = assigned([10, 66, 0, 2], Some("fd66::2"), 1309);
        let after = assigned([10, 66, 0, 2], Some("fd66::2"), 1331);
        assert_eq!(
            joined(readdress_argv("utun7", Some(before), after)),
            ["ifconfig utun7 mtu 1331"]
        );
        assert!(
            readdress_argv("utun7", Some(after), after).is_empty(),
            "the same assignment again changes nothing"
        );
        let new_v6 = assigned([10, 66, 0, 2], Some("fd66::7"), 1288);
        assert_eq!(
            joined(readdress_argv("utun7", Some(after), new_v6)),
            [
                "ifconfig utun7 mtu 1288",
                "ifconfig utun7 inet6 fd66::7/128",
                "ifconfig utun7 inet6 fd66::2 delete",
            ],
            "the IPv4 address stays when only the IPv6 one and the budget move"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unnamed_linux_device_is_opened_under_the_name_every_later_step_uses() {
        // A system-VPN daemon asks for no name and lets the OS pick, which
        // macOS reads back; Linux does not, so the setup must name the device
        // itself or `ip addr add ... dev ""` fails and no session comes up.
        assert_eq!(linux_tun_name(""), DEFAULT_LINUX_TUN_NAME);
        assert_eq!(linux_tun_name("wg7"), "wg7", "a name asked for is kept");
    }
    #[cfg(target_os = "macos")]
    use std::net::Ipv4Addr;

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_interface_up_addresses_the_point_to_point_utun_then_up() {
        let cmds = interface_up_argv_macos("utun7", Ipv4Addr::new(10, 66, 0, 2), None, 1280);
        assert_eq!(
            cmds[0],
            vec![
                "ifconfig",
                "utun7",
                "inet",
                "10.66.0.2",
                &warrenguard_config::TUNNEL_GATEWAY_IP.to_string(),
                "mtu",
                "1280",
                "up"
            ],
            "the utun must be addressed point-to-point with the shared tunnel \
             gateway and brought up in one ifconfig line"
        );
        assert_eq!(cmds.len(), 1, "v4-only: a single ifconfig line");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_carrier_route_escape_pins_the_exit_to_the_physical_gateway() {
        // The unbound carrier socket must reach the exit via the physical
        // gateway, not the split-default `/1` capture (which would loop the
        // tunnel onto itself). The escape is a `<exit>/32` host route.
        let exit: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(
            carrier_route_add_argv_macos(exit, "192.168.1.1"),
            vec!["route", "-n", "add", "-host", "203.0.113.9", "192.168.1.1"]
        );
        assert_eq!(
            carrier_route_del_argv_macos(exit),
            vec!["route", "-n", "delete", "-host", "203.0.113.9"],
            "teardown deletes exactly the carrier host route, keyed on the exit IP"
        );
    }
}
