//! Whole-Mac egress lock of a macOS cluster node (`cluster_nodes.egress_lock`).
//!
//! CRAG's Seatbelt profile only covers the processes CRAG starts. With the lock on, pf on the
//! Mac drops every outbound packet except:
//! - to the upstream proxies of the node's slots (table `<vm2_upstreams>`: the proxy IPs named
//!   by the slots' `run/kin-proxy.json`);
//! - from the SSH server's ports;
//! - TCP to the default gateways (table `<vm2_gateways>`, refreshed by the daemon), so a hoster's
//!   LAN agent polling its router keeps working.
//!
//! Both are stateless: connections open while the ruleset loads have no pf state, and a stateful
//! rule would cut the control plane's SSH session and the forwarders' live upstream connections.
//! Inbound traffic is not filtered, so their replies come back without state too. Also allowed:
//! replies to inbound TCP connections (new SSH logins, direct links, Screen Sharing), DHCP and
//! IPv6 neighbour discovery.
//!
//! DNS and NTP are blocked with everything else, so `kin-proxy.json` names the proxy by an IP
//! the control plane resolved.
//!
//! Root-owned node files, written with `sudo -n`:
//! - [`RULESET_PATH`]: Apple's anchor points plus the lock rules, loaded as the main ruleset
//!   (`/etc/pf.conf` stays untouched: a macOS update cannot drop the lock, and unlocking is a
//!   reload of `/etc/pf.conf`);
//! - [`UPSTREAMS_PATH`]: the table contents;
//! - [`DAEMON_PATH`]: a LaunchDaemon that loads the ruleset at boot and every 30 s puts it back
//!   when something else (Apple's own pfctl job, another app) replaced it.
//!
//! Turning the lock on is commit-confirmed: a root timer restores `/etc/pf.conf` after
//! [`REVERT_AFTER_SECS`] unless the control plane, still connected and able to open a fresh SSH
//! connection, cancels it.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{Value, json};

use crate::error::{ClusterError, ClusterResult};
use crate::manager::ClusterManager;
use crate::node_host::NodeHost;
use crate::remote_fs::run_remote;
use crate::repo::NodeRecord;
use crate::ssh::session::{SshSession, shell_quote};

pub const RULESET_PATH: &str = "/etc/pf.anchors/com.vm2api.conf";
pub const UPSTREAMS_PATH: &str = "/etc/pf.anchors/com.vm2api.upstreams";
pub const DAEMON_LABEL: &str = "com.vm2api.egress-lock";
pub const DAEMON_PATH: &str = "/Library/LaunchDaemons/com.vm2api.egress-lock.plist";
pub const TABLE: &str = "vm2_upstreams";
/// The default gateways (TCP only), so the hoster's LAN agent can still reach its router.
pub const GATEWAY_TABLE: &str = "vm2_gateways";
/// How long an unconfirmed lock stays before the root timer restores `/etc/pf.conf`.
pub const REVERT_AFTER_SECS: u32 = 90;
/// The LaunchDaemon's re-check period.
pub const REASSERT_SECS: u32 = 30;
const PENDING_PREFIX: &str = "/var/run/com.vm2api.egress-lock.pending-";
const LOG_PATH: &str = "/var/log/com.vm2api.egress-lock.log";
const HEREDOC_TAG: &str = "VM2_EGRESS_LOCK_EOF";
const PROXY_CONFIG: &str = "kin-proxy.json";
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(60);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
const FRESH_SSH_TIMEOUT: Duration = Duration::from_secs(30);

pub const LOCKED_LOCAL_EXIT: &str =
    "节点已开启整机出网锁，槽位不能使用节点本机网络出口，请先绑定 SOCKS5 / HTTP 代理";

/// The pf ruleset; `ssh_ports` are the local ports the SSH server listens on.
pub fn render_ruleset(ssh_ports: &[u16]) -> String {
    let ports = ssh_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"# vm2api egress lock: every outbound packet is dropped except the slots' upstream proxies.
# Turn it off from the panel, or on this Mac:
#   sudo launchctl bootout system/{DAEMON_LABEL}; sudo rm -f {DAEMON_PATH}; sudo pfctl -f /etc/pf.conf
table <{TABLE}> persist file "{UPSTREAMS_PATH}"
table <{GATEWAY_TABLE}> persist
set skip on lo0
scrub-anchor "com.apple/*"
nat-anchor "com.apple/*"
rdr-anchor "com.apple/*"
dummynet-anchor "com.apple/*"
pass out quick proto tcp from any port {{ {ports} }} to any no state
pass out quick proto {{ tcp, udp }} to <{TABLE}> no state
pass out quick proto tcp to <{GATEWAY_TABLE}> no state
pass out quick inet proto udp from any port 68 to any port 67 keep state
pass out quick inet6 proto udp from any port 546 to any port 547 keep state
pass out quick inet6 proto ipv6-icmp icmp6-type {{ neighbrsol, neighbradv, routersol }} keep state
block return out quick all
pass in proto tcp all keep state
pass in inet proto icmp icmp-type echoreq keep state
pass in inet6 proto ipv6-icmp icmp6-type echoreq keep state
anchor "com.apple/*"
load anchor "com.apple" from "/etc/pf.anchors/com.apple"
"#
    )
}

/// The table file: one address per line.
pub fn render_upstreams(ips: &BTreeSet<IpAddr>) -> String {
    ips.iter().map(|ip| format!("{ip}\n")).collect()
}

/// Shell lines (root) that load the ruleset when pf is off or holds another ruleset.
fn reassert_lines() -> String {
    format!(
        r#"if ! /sbin/pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' || ! /sbin/pfctl -s rules 2>/dev/null | grep -qF '<{TABLE}>'; then
  out=$(/sbin/pfctl -E -f {RULESET_PATH} 2>&1) || {{ printf '%s\n' "$out" >&2; exit 1; }}
  /sbin/pfctl -q -t {TABLE} -T replace -f {UPSTREAMS_PATH}
fi"#
    )
}

/// Shell lines (root) that put the current default gateways into [`GATEWAY_TABLE`]. Scoped
/// (`fe80::1%en0`) and interface (`link#5`) gateways are skipped: pf tables take plain addresses.
fn gateway_lines() -> String {
    format!(
        r#"gw=$( {{ /sbin/route -n get default 2>/dev/null; /sbin/route -n get -inet6 default 2>/dev/null; }} | awk '$1=="gateway:" && $2 ~ /^[0-9a-fA-F.:]+$/ {{print $2}}' )
if [ -n "$gw" ]; then /sbin/pfctl -q -t {GATEWAY_TABLE} -T replace $gw; else /sbin/pfctl -q -t {GATEWAY_TABLE} -T flush; fi"#
    )
}

/// The LaunchDaemon: at boot and every [`REASSERT_SECS`], reload the ruleset if it is gone and
/// follow default-gateway changes (DHCP).
pub fn daemon_plist() -> String {
    let script = format!(
        "[ -f {RULESET_PATH} ] || exit 0\n{}\n{}",
        reassert_lines(),
        gateway_lines()
    );
    crate::native_slot::render_plist(&json!({
        "Label": DAEMON_LABEL,
        "ProgramArguments": ["/bin/sh", "-c", script],
        "RunAtLoad": true,
        "StartInterval": REASSERT_SECS,
        "StandardOutPath": LOG_PATH,
        "StandardErrorPath": LOG_PATH,
    }))
}

fn heredoc(path: &str, body: &str) -> String {
    debug_assert!(!body.lines().any(|l| l == HEREDOC_TAG));
    let body = if body.is_empty() || body.ends_with('\n') {
        body.to_string()
    } else {
        format!("{body}\n")
    };
    format!("cat > {path} <<'{HEREDOC_TAG}'\n{body}{HEREDOC_TAG}\n")
}

/// `script` as root: itself for a root login, else through `sudo -n`.
pub fn as_root(uid: u32, script: &str) -> String {
    if uid == 0 {
        script.to_string()
    } else {
        format!("/usr/bin/sudo -n /bin/sh -c {}", shell_quote(script))
    }
}

/// Install the files, arm the revert timer, load the ruleset and the daemon (root).
pub fn apply_script(ruleset: &str, upstreams: &str, token: &str) -> String {
    let mark = format!("{PENDING_PREFIX}{token}");
    let revert = format!(
        "sleep {REVERT_AFTER_SECS}; [ -f \"$1\" ] || exit 0; rm -f \"$1\"; \
         /bin/launchctl bootout system/{DAEMON_LABEL} >/dev/null 2>&1; rm -f {DAEMON_PATH}; \
         /sbin/pfctl -q -f /etc/pf.conf"
    );
    [
        "set -eu".to_string(),
        "umask 022".into(),
        "mkdir -p /etc/pf.anchors".into(),
        heredoc(&format!("{UPSTREAMS_PATH}.tmp"), upstreams),
        format!("mv -f {UPSTREAMS_PATH}.tmp {UPSTREAMS_PATH}"),
        heredoc(&format!("{RULESET_PATH}.tmp"), ruleset),
        format!(
            "out=$(/sbin/pfctl -n -f {RULESET_PATH}.tmp 2>&1) || {{ printf '%s\\n' \"$out\" >&2; exit 4; }}"
        ),
        format!("mv -f {RULESET_PATH}.tmp {RULESET_PATH}"),
        heredoc(&format!("{DAEMON_PATH}.tmp"), &daemon_plist()),
        format!("chown root:wheel {DAEMON_PATH}.tmp && chmod 644 {DAEMON_PATH}.tmp"),
        format!("mv -f {DAEMON_PATH}.tmp {DAEMON_PATH}"),
        format!("rm -f {PENDING_PREFIX}*"),
        format!(": > {mark}"),
        format!(
            "nohup /bin/sh -c {} sh {mark} </dev/null >/dev/null 2>&1 &",
            shell_quote(&revert)
        ),
        format!(
            "out=$(/sbin/pfctl -E -f {RULESET_PATH} 2>&1) || {{ printf '%s\\n' \"$out\" >&2; exit 5; }}"
        ),
        format!("/sbin/pfctl -q -t {TABLE} -T replace -f {UPSTREAMS_PATH}"),
        gateway_lines(),
        format!("/bin/launchctl bootout system/{DAEMON_LABEL} >/dev/null 2>&1 || true"),
        format!("/bin/launchctl bootstrap system {DAEMON_PATH}"),
    ]
    .join("\n")
}

/// Cancel the revert timer of [`apply_script`] (root).
pub fn confirm_script(token: &str) -> String {
    let mark = format!("{PENDING_PREFIX}{token}");
    format!("test -f {mark} && rm -f {mark}")
}

/// Rewrite the table (and its file), reloading the ruleset first when it is not active (root).
pub fn sync_script(upstreams: &str) -> String {
    [
        "set -eu".to_string(),
        "umask 022".into(),
        format!("[ -f {RULESET_PATH} ] || {{ echo 'egress lock ruleset {RULESET_PATH} is missing' >&2; exit 3; }}"),
        heredoc(&format!("{UPSTREAMS_PATH}.tmp"), upstreams),
        format!("mv -f {UPSTREAMS_PATH}.tmp {UPSTREAMS_PATH}"),
        reassert_lines(),
        format!("/sbin/pfctl -q -t {TABLE} -T replace -f {UPSTREAMS_PATH}"),
        gateway_lines(),
        format!("/sbin/pfctl -s rules 2>/dev/null | grep -qF '<{TABLE}>'"),
    ]
    .join("\n")
}

/// Drop the daemon and the files, then reload Apple's `/etc/pf.conf` (root).
pub fn remove_script() -> String {
    [
        format!("/bin/launchctl bootout system/{DAEMON_LABEL} >/dev/null 2>&1 || true"),
        format!("rm -f {DAEMON_PATH} {PENDING_PREFIX}*"),
        "out=$(/sbin/pfctl -f /etc/pf.conf 2>&1) || { printf '%s\\n' \"$out\" >&2; exit 1; }"
            .into(),
        format!("rm -f {RULESET_PATH} {UPSTREAMS_PATH}"),
    ]
    .join("\n")
}

/// What [`status_script`] reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockStatus {
    pub pf_enabled: bool,
    pub rules: bool,
    pub table: usize,
    pub daemon: bool,
    pub loaded: bool,
}

impl LockStatus {
    pub fn active(&self) -> bool {
        self.pf_enabled && self.rules && self.daemon && self.loaded
    }

    /// What is missing, for messages.
    pub fn problems(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.pf_enabled {
            out.push("pf 未启用");
        }
        if !self.rules {
            out.push("锁定规则未加载");
        }
        if !self.daemon {
            out.push("开机守护任务文件缺失");
        } else if !self.loaded {
            out.push("开机守护任务未加载");
        }
        out
    }
}

/// pf status, our rules, the table size and the daemon (root).
pub fn status_script() -> String {
    format!(
        r#"echo "pf $(/sbin/pfctl -s info 2>/dev/null | awk '/^Status:/{{print $2; exit}}')"
if /sbin/pfctl -s rules 2>/dev/null | grep -qF '<{TABLE}>'; then echo "rules yes"; else echo "rules no"; fi
echo "table $(/sbin/pfctl -t {TABLE} -T show 2>/dev/null | wc -l | tr -d ' ')"
if [ -f {DAEMON_PATH} ]; then echo "daemon yes"; else echo "daemon no"; fi
if /bin/launchctl print system/{DAEMON_LABEL} >/dev/null 2>&1; then echo "loaded yes"; else echo "loaded no"; fi"#
    )
}

pub fn parse_status(out: &str) -> LockStatus {
    let mut st = LockStatus::default();
    for line in out.lines() {
        let Some((k, v)) = line.trim().split_once(' ') else {
            continue;
        };
        let v = v.trim();
        match k {
            "pf" => st.pf_enabled = v == "Enabled",
            "rules" => st.rules = v == "yes",
            "table" => st.table = v.parse().unwrap_or(0),
            "daemon" => st.daemon = v == "yes",
            "loaded" => st.loaded = v == "yes",
            _ => {}
        }
    }
    st
}

/// The SSH server's local ports: this session's (`$SSH_CONNECTION`) and `sshd -T`'s.
pub fn ssh_ports_script(uid: u32) -> String {
    let sudo = if uid == 0 { "" } else { "/usr/bin/sudo -n " };
    format!(
        "printf 'conn %s\\n' \"${{SSH_CONNECTION:-}}\"\n{sudo}/usr/sbin/sshd -T 2>/dev/null | awk '$1==\"port\"{{print \"port\", $2}}'"
    )
}

pub fn parse_ssh_ports(out: &str) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    for line in out.lines() {
        let mut it = line.split_whitespace();
        let port = match it.next() {
            // client_ip client_port server_ip server_port
            Some("conn") => it.nth(3),
            Some("port") => it.next(),
            _ => None,
        };
        if let Some(p) = port.and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0) {
            ports.insert(p);
        }
    }
    ports.into_iter().collect()
}

/// Print every slot's `run/kin-proxy.json` on the node, each after a `==> <path>` line.
pub fn proxy_configs_script(root: &str) -> String {
    format!(
        "for f in {}/*/run/{PROXY_CONFIG}; do [ -f \"$f\" ] || continue; printf '\\n==> %s\\n' \"$f\"; cat \"$f\"; done",
        shell_quote(&format!("{root}/vms"))
    )
}

/// The proxy host of a `kin-proxy.json` URL (brackets of an IPv6 literal dropped).
pub fn proxy_url_host(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    let h = u.host_str()?.trim_start_matches('[').trim_end_matches(']');
    (!h.is_empty()).then(|| h.to_string())
}

/// `(slot id, proxy host)` of each config [`proxy_configs_script`] printed.
pub fn parse_proxy_configs(out: &str) -> Vec<(String, Option<String>)> {
    let mut rows = Vec::new();
    for chunk in out.split("\n==> ").skip(1) {
        let (path, json) = chunk.split_once('\n').unwrap_or((chunk, ""));
        let slot = path
            .trim()
            .strip_suffix(&format!("/run/{PROXY_CONFIG}"))
            .and_then(|p| p.rsplit('/').next())
            .unwrap_or_default()
            .to_string();
        let host = serde_json::from_str::<Value>(json.trim())
            .ok()
            .and_then(|v| {
                v.get("proxy_url")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .and_then(|u| proxy_url_host(&u));
        rows.push((slot, host));
    }
    rows
}

/// The table contents and the slots whose forwarder still names its proxy by domain.
pub fn upstream_set(configs: &[(String, Option<String>)]) -> (BTreeSet<IpAddr>, Vec<String>) {
    let mut ips = BTreeSet::new();
    let mut by_name = Vec::new();
    for (slot, host) in configs {
        match host.as_deref().map(str::parse::<IpAddr>) {
            Some(Ok(ip)) => {
                ips.insert(ip);
            }
            _ => by_name.push(slot.clone()),
        }
    }
    (ips, by_name)
}

/// The address a forwarder dials: the first IPv4 one, else IPv6 when enabled.
pub fn choose_ip(
    addrs: impl IntoIterator<Item = SocketAddr>,
    ipv6_enabled: bool,
) -> Option<IpAddr> {
    let addrs: Vec<IpAddr> = addrs.into_iter().map(|a| a.ip()).collect();
    addrs
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| addrs.iter().find(|ip| ipv6_enabled && ip.is_ipv6()))
        .copied()
}

/// `url` with its host replaced by `ip` (no path added to a special scheme's bare authority).
pub fn with_ip_host(url: &str, ip: IpAddr) -> Option<String> {
    let mut u = url::Url::parse(url).ok()?;
    u.set_ip_host(ip).ok()?;
    let mut out = u.to_string();
    if u.path() == "/" && !url.ends_with('/') && u.query().is_none() && u.fragment().is_none() {
        out.pop();
    }
    Some(out)
}

/// The proxy URL a macOS slot's forwarder gets: a domain host is resolved here, because the
/// node may have no DNS (egress lock) and pf can only allow addresses.
pub async fn resolve_proxy_url(url: &str, ipv6_enabled: bool) -> ClusterResult<String> {
    let failed = |m: String| ClusterError::new(502, "proxy_resolve_failed", m);
    let u = url::Url::parse(url).map_err(|_| failed("代理地址无效".into()))?;
    let Some(host) = proxy_url_host(url) else {
        return Err(failed("代理地址缺少主机".into()));
    };
    if host.parse::<IpAddr>().is_ok() {
        return Ok(url.to_string());
    }
    let port = u
        .port()
        .unwrap_or(if u.scheme() == "http" { 80 } else { 1080 });
    let addrs = tokio::time::timeout(
        RESOLVE_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| failed(format!("解析代理域名 {host} 超时")))?
    .map_err(|e| failed(format!("解析代理域名 {host} 失败：{e}")))?;
    let ip = choose_ip(addrs, ipv6_enabled)
        .ok_or_else(|| failed(format!("代理域名 {host} 没有可用的地址")))?;
    with_ip_host(url, ip).ok_or_else(|| failed(format!("无法改写代理地址 {host}")))
}

/// Slots on the node without a SOCKS5 / HTTP exit (local egress or none).
pub fn unproxied_slots(vms: &[Value]) -> Vec<String> {
    vms.iter()
        .filter(|vm| {
            let p = vm.get("proxy").map(crate::js::to_js);
            !vm2_slot::naming::has_bound_exit(p.as_ref())
                || vm2_slot::naming::is_local_egress_proxy(p.as_ref())
        })
        .map(|vm| {
            vm.get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        })
        .collect()
}

/// Whether `node_id` is locked in a node listing (`cluster_nodes` rows).
pub fn node_egress_locked(nodes: &[Value], node_id: &str) -> bool {
    nodes.iter().any(|n| {
        n.get("id").and_then(Value::as_str) == Some(node_id)
            && n.get("egress_lock").and_then(Value::as_bool) == Some(true)
    })
}

/// `409 node_egress_locked`: a slot of a locked node may not use the node's own network.
pub fn locked_local_exit() -> ClusterError {
    ClusterError::new(409, "node_egress_locked", LOCKED_LOCAL_EXIT)
}

fn need_sudo() -> ClusterError {
    ClusterError::new(
        409,
        "egress_sudo_required",
        "节点需要 root 或免密 sudo 才能写 pf 出网锁规则",
    )
}

pub fn assert_root_or_sudo(host: &NodeHost) -> ClusterResult<()> {
    if host.uid == 0 || host.sudo {
        Ok(())
    } else {
        Err(need_sudo())
    }
}

static SYNC_LOCKS: LazyLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// One table writer per node: two slots starting at once must not drop each other's address.
fn node_lock(node_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    SYNC_LOCKS
        .lock()
        .entry(node_id.to_string())
        .or_default()
        .clone()
}

async fn read_upstreams(
    s: &dyn SshSession,
    root: &str,
) -> ClusterResult<(BTreeSet<IpAddr>, Vec<String>)> {
    let out = run_remote(
        s,
        &proxy_configs_script(root),
        Some(Duration::from_secs(20)),
        Some("egress_lock_read_failed"),
    )
    .await?;
    Ok(upstream_set(&parse_proxy_configs(&out)))
}

/// Rewrite the node's allowlist from its slots' forwarder configs; returns the address count.
pub async fn sync_allowlist(
    s: &dyn SshSession,
    host: &NodeHost,
    node_id: &str,
) -> ClusterResult<usize> {
    assert_root_or_sudo(host)?;
    let lock = node_lock(node_id);
    let _held = lock.lock().await;
    let (ips, by_name) = read_upstreams(s, &host.root).await?;
    if !by_name.is_empty() {
        tracing::warn!(node = %node_id, slots = ?by_name, "[egress-lock] forwarders still name their proxy by domain; restart those slots");
    }
    run_remote(
        s,
        &as_root(host.uid, &sync_script(&render_upstreams(&ips))),
        Some(SCRIPT_TIMEOUT),
        Some("egress_lock_sync_failed"),
    )
    .await?;
    Ok(ips.len())
}

pub async fn read_status(s: &dyn SshSession, host: &NodeHost) -> ClusterResult<LockStatus> {
    assert_root_or_sudo(host)?;
    let out = run_remote(
        s,
        &as_root(host.uid, &status_script()),
        Some(Duration::from_secs(20)),
        Some("egress_lock_status_failed"),
    )
    .await?;
    Ok(parse_status(&out))
}

async fn remove(s: &dyn SshSession, host: &NodeHost) -> ClusterResult<()> {
    run_remote(
        s,
        &as_root(host.uid, &remove_script()),
        Some(SCRIPT_TIMEOUT),
        Some("egress_lock_remove_failed"),
    )
    .await
    .map(|_| ())
}

/// Log in again over a fresh connection: the node must stay reachable after a reconnect.
async fn fresh_login(mgr: &ClusterManager, id: &str) -> ClusterResult<()> {
    let attempt = async {
        let target = mgr.target_for(id).await?;
        let (session, _) = crate::ssh::client::connect_ssh(target).await?;
        let r = run_remote(&*session, "true", Some(Duration::from_secs(15)), None).await;
        session.close();
        r.map(|_| ())
    };
    tokio::time::timeout(FRESH_SSH_TIMEOUT, attempt)
        .await
        .unwrap_or_else(|_| Err(ClusterError::new(504, "ssh_timeout", "新建 SSH 连接超时")))
}

fn lock_error(code: &str, msg: impl Into<String>) -> ClusterError {
    ClusterError::new(409, code, msg)
}

async fn apply(
    mgr: &ClusterManager,
    id: &str,
    s: &dyn SshSession,
    host: &NodeHost,
) -> ClusterResult<()> {
    let unproxied = unproxied_slots(&mgr.vm_records_on_node(id));
    if !unproxied.is_empty() {
        return Err(lock_error(
            "egress_lock_unproxied_slots",
            format!(
                "这些槽位没有绑定 SOCKS5 / HTTP 代理，锁定后无法出网，请先绑定代理：{}",
                unproxied.join("、")
            ),
        ));
    }
    let lock = node_lock(id);
    let _held = lock.lock().await;
    let (ips, by_name) = read_upstreams(s, &host.root).await?;
    if !by_name.is_empty() {
        return Err(lock_error(
            "egress_lock_slots_need_restart",
            format!(
                "这些槽位的 kin-proxy 仍按域名连接代理，锁定后无法解析 DNS，请先重启它们：{}",
                by_name.join("、")
            ),
        ));
    }
    let ports = parse_ssh_ports(
        &run_remote(
            s,
            &ssh_ports_script(host.uid),
            Some(Duration::from_secs(15)),
            None,
        )
        .await?,
    );
    if ports.is_empty() {
        return Err(ClusterError::new(
            502,
            "egress_lock_ssh_port_unknown",
            "无法确定节点 SSH 服务端口，未开启出网锁",
        ));
    }
    let token = vm2_slot::util::random_hex(8)
        .map_err(|e| ClusterError::new(500, "egress_lock_apply_failed", e.to_string()))?;
    run_remote(
        s,
        &as_root(
            host.uid,
            &apply_script(&render_ruleset(&ports), &render_upstreams(&ips), &token),
        ),
        Some(SCRIPT_TIMEOUT),
        Some("egress_lock_apply_failed"),
    )
    .await?;
    let checked = async {
        fresh_login(mgr, id).await.map_err(|e| {
            ClusterError::new(
                502,
                "egress_lock_unconfirmed",
                format!("锁定后无法新建 SSH 连接（{}），已撤销出网锁", e.message),
            )
        })?;
        run_remote(
            s,
            &as_root(host.uid, &confirm_script(&token)),
            Some(Duration::from_secs(20)),
            Some("egress_lock_unconfirmed"),
        )
        .await?;
        let st = read_status(s, host).await?;
        if !st.active() {
            return Err(ClusterError::new(
                502,
                "egress_lock_inactive",
                format!("出网锁未生效：{}", st.problems().join("，")),
            ));
        }
        Ok(())
    }
    .await;
    if let Err(e) = checked {
        // The revert timer is the fallback when this session is gone too.
        if let Err(r) = remove(s, host).await {
            tracing::warn!(node = %id, error = %r.message, "[egress-lock] undo failed; the revert timer restores /etc/pf.conf");
        }
        return Err(e);
    }
    Ok(())
}

/// `PATCH /cluster/nodes/:id { egress_lock, expected_updated_at }`: lock or unlock the Mac.
pub async fn set_node_egress_lock(
    mgr: &ClusterManager,
    id: &str,
    enabled: bool,
    expected_updated_at: &str,
) -> ClusterResult<NodeRecord> {
    let node = mgr
        .repo
        .get(id)
        .await?
        .ok_or_else(|| ClusterError::new(404, "node_not_found", "节点不存在"))?;
    if node.updated_at() != expected_updated_at {
        return Err(crate::node_edit::node_edit_conflict());
    }
    if mgr.node_platform(id).await != "darwin" {
        return Err(lock_error(
            "egress_lock_darwin_only",
            "只有 macOS 节点支持整机出网锁",
        ));
    }
    let conn = mgr.conn(id)?;
    let host = mgr.remote_host(id).await?;
    assert_root_or_sudo(&host)?;
    let s = &*conn.session;
    if enabled {
        apply(mgr, id, s, &host).await?;
    } else {
        remove(s, &host).await?;
    }
    let saved = mgr
        .repo
        .set_egress_lock(id, enabled, expected_updated_at)
        .await;
    let saved = match saved {
        Ok(Some(saved)) => saved,
        other => {
            // An unsaved lock would leave the node locked behind a row that says unlocked.
            if enabled {
                let _ = remove(s, &host).await;
            }
            return Err(other
                .err()
                .unwrap_or_else(crate::node_edit::node_edit_conflict));
        }
    };
    tracing::info!(node = %id, enabled, "[egress-lock] node egress lock changed");
    mgr.notify_nodes_changed();
    Ok(saved)
}

/// `{ egress_lock: bool, expected_updated_at }` and nothing else.
pub fn egress_lock_patch(patch: &Value) -> Option<ClusterResult<(bool, String)>> {
    let p = patch.as_object()?;
    p.get("egress_lock")?;
    if p.keys()
        .any(|k| k != "egress_lock" && k != "expected_updated_at")
    {
        return Some(Err(ClusterError::new(
            400,
            "invalid_node_patch",
            "出网锁开关不能与其他节点字段一起修改",
        )));
    }
    let Some(on) = p.get("egress_lock").and_then(Value::as_bool) else {
        return Some(Err(ClusterError::new(
            400,
            "invalid_node_patch",
            "egress_lock 必须是布尔值",
        )));
    };
    match p.get("expected_updated_at").and_then(Value::as_str) {
        Some(v) if !v.is_empty() => Some(Ok((on, v.to_string()))),
        _ => Some(Err(ClusterError::new(
            400,
            "invalid_node_patch",
            "缺少节点配置版本，请刷新后重试",
        ))),
    }
}

/// Whether a PATCH body only toggles the egress lock.
pub fn is_egress_lock_patch(patch: &Value) -> bool {
    matches!(egress_lock_patch(patch), Some(Ok(_)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_blocks_everything_but_upstreams_ssh_and_lan_basics() {
        let r = render_ruleset(&[22, 2222]);
        assert!(r.contains(&format!(
            "table <{TABLE}> persist file \"{UPSTREAMS_PATH}\""
        )));
        assert!(r.contains("pass out quick proto tcp from any port { 22, 2222 } to any no state"));
        assert!(r.contains("pass out quick proto { tcp, udp } to <vm2_upstreams> no state"));
        assert!(r.contains("table <vm2_gateways> persist\n"));
        assert!(r.contains("pass out quick proto tcp to <vm2_gateways> no state"));
        assert!(r.contains("block return out quick all"));
        // No DNS / NTP exception.
        assert!(!r.contains("port 53"));
        assert!(!r.contains("port 123"));
        // Our quick rules come before Apple's anchor, so nothing in it can reopen egress.
        let block = r.find("block return out quick all").unwrap();
        let apple = r.find("anchor \"com.apple/*\"\nload anchor").unwrap();
        assert!(block < apple);
        assert!(r.ends_with("load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ruleset_parses_with_this_macs_pfctl() {
        let dir = std::env::temp_dir().join(format!("vm2-egress-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ups = dir.join("upstreams");
        let mut ips = BTreeSet::new();
        ips.insert("203.0.113.7".parse::<IpAddr>().unwrap());
        ips.insert("2001:db8::1".parse::<IpAddr>().unwrap());
        std::fs::write(&ups, render_upstreams(&ips)).unwrap();
        let conf = dir.join("ruleset");
        let ruleset = render_ruleset(&[22]).replace(UPSTREAMS_PATH, ups.to_str().unwrap());
        std::fs::write(&conf, ruleset).unwrap();
        let out = std::process::Command::new("/sbin/pfctl")
            .args(["-n", "-f"])
            .arg(&conf)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn daemon_reasserts_the_ruleset() {
        let p = daemon_plist();
        assert!(p.contains(&format!("<string>{DAEMON_LABEL}</string>")));
        assert!(p.contains("<key>StartInterval</key>"));
        assert!(p.contains(&format!("/sbin/pfctl -E -f {RULESET_PATH}")));
        assert!(p.contains("grep -qF &apos;&lt;vm2_upstreams&gt;&apos;"));
        assert!(p.contains("-t vm2_gateways -T replace $gw"));
    }

    #[test]
    fn upstreams_one_per_line() {
        let mut ips = BTreeSet::new();
        assert_eq!(render_upstreams(&ips), "");
        ips.insert("198.51.100.2".parse().unwrap());
        ips.insert("2001:db8::5".parse().unwrap());
        assert_eq!(render_upstreams(&ips), "198.51.100.2\n2001:db8::5\n");
    }

    #[test]
    fn scripts_run_as_root_through_sudo() {
        assert_eq!(as_root(0, "id -u"), "id -u");
        assert_eq!(as_root(501, "id -u"), "/usr/bin/sudo -n /bin/sh -c 'id -u'");
        let a = apply_script("RULES\n", "1.2.3.4\n", "abc");
        assert!(a.contains(&format!(": > {PENDING_PREFIX}abc")));
        assert!(a.contains(&format!("sleep {REVERT_AFTER_SECS}")));
        // The revert timer is armed before the ruleset is loaded.
        // (The daemon plist embedded earlier carries its own indented pfctl -E line.)
        assert!(a.find("\nnohup").unwrap() < a.find("\nout=$(/sbin/pfctl -E -f").unwrap());
        assert!(a.contains("1.2.3.4\nVM2_EGRESS_LOCK_EOF\n"));
        assert_eq!(
            confirm_script("abc"),
            format!("test -f {PENDING_PREFIX}abc && rm -f {PENDING_PREFIX}abc")
        );
        let r = remove_script();
        assert!(r.find("bootout").unwrap() < r.find("/sbin/pfctl -f /etc/pf.conf").unwrap());
        let s = sync_script("");
        assert!(s.contains(&format!(
            "cat > {UPSTREAMS_PATH}.tmp <<'VM2_EGRESS_LOCK_EOF'\nVM2_EGRESS_LOCK_EOF\n"
        )));
    }

    #[test]
    fn ssh_ports_from_session_and_sshd() {
        let out = "conn 203.0.113.9 51234 192.168.1.20 2222\nport 22\nport 2222\n";
        assert_eq!(parse_ssh_ports(out), vec![22, 2222]);
        assert_eq!(parse_ssh_ports("conn \n"), Vec::<u16>::new());
        assert_eq!(parse_ssh_ports("conn a b c 0\nport x\n"), Vec::<u16>::new());
        assert!(ssh_ports_script(501).contains("/usr/bin/sudo -n /usr/sbin/sshd -T"));
        assert!(!ssh_ports_script(0).contains("sudo"));
    }

    #[test]
    fn status_parsing() {
        let st = parse_status("pf Enabled\nrules yes\ntable 3\ndaemon yes\nloaded yes\n");
        assert!(st.active());
        assert_eq!(st.table, 3);
        let st = parse_status("pf Disabled\nrules no\ntable 0\ndaemon yes\nloaded no\n");
        assert!(!st.active());
        assert_eq!(
            st.problems(),
            vec!["pf 未启用", "锁定规则未加载", "开机守护任务未加载"]
        );
    }

    #[test]
    fn allowlist_from_forwarder_configs() {
        let out = "\n==> /Users/m/.vm2api/vms/vm-a/run/kin-proxy.json\n{\n  \"proxy_id\": \"px1\",\n  \"proxy_url\": \"socks5h://u:p%40@203.0.113.7:1080\",\n  \"listen_http\": \"127.0.0.1:38000\"\n}\n\
                   \n==> /Users/m/.vm2api/vms/vm-b/run/kin-proxy.json\n{\"proxy_url\": \"http://[2001:db8::1]:8080\"}\n\
                   \n==> /Users/m/.vm2api/vms/vm-c/run/kin-proxy.json\n{\"proxy_url\": \"socks5h://proxy.example.com:1080\"}\n\
                   \n==> /Users/m/.vm2api/vms/vm-d/run/kin-proxy.json\nnot json\n";
        let rows = parse_proxy_configs(out);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0], ("vm-a".into(), Some("203.0.113.7".into())));
        let (ips, by_name) = upstream_set(&rows);
        assert_eq!(
            ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            vec!["203.0.113.7", "2001:db8::1"]
        );
        assert_eq!(by_name, vec!["vm-c", "vm-d"]);
        assert!(
            proxy_configs_script("/Users/m/.vm2api")
                .contains("'/Users/m/.vm2api/vms'/*/run/kin-proxy.json")
        );
    }

    #[test]
    fn ip_choice_and_url_rewrite() {
        let v4: SocketAddr = "198.51.100.3:1080".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::3]:1080".parse().unwrap();
        assert_eq!(choose_ip([v6, v4], false), Some(v4.ip()));
        assert_eq!(choose_ip([v6], false), None);
        assert_eq!(choose_ip([v6], true), Some(v6.ip()));
        assert_eq!(
            with_ip_host("socks5h://user:p%40ss@proxy.example.com:1080", v4.ip()).as_deref(),
            Some("socks5h://user:p%40ss@198.51.100.3:1080")
        );
        assert_eq!(
            with_ip_host("http://u:p@proxy.example.com:8080", v6.ip()).as_deref(),
            Some("http://u:p@[2001:db8::3]:8080")
        );
    }

    #[tokio::test]
    async fn ip_hosts_are_kept_and_localhost_resolves() {
        let url = "socks5h://u:p@203.0.113.7:1080";
        assert_eq!(resolve_proxy_url(url, false).await.unwrap(), url);
        let r = resolve_proxy_url("socks5h://localhost:1080", true)
            .await
            .unwrap();
        let host = proxy_url_host(&r).unwrap();
        assert!(host.parse::<IpAddr>().unwrap().is_loopback(), "{r}");
    }

    #[test]
    fn unproxied_slots_are_local_or_unbound() {
        let vms = vec![
            json!({"id": "a", "proxy": {"id": "px1", "host": "203.0.113.7", "port": 1080, "scheme": "socks5"}}),
            json!({"id": "b", "proxy": {"id": "px-local", "host": "local", "scheme": "local"}}),
            json!({"id": "c", "proxy": null}),
            json!({"id": "d", "proxy": {"id": "px2", "url": "http://198.51.100.1:8080"}}),
        ];
        assert_eq!(unproxied_slots(&vms), vec!["b", "c"]);
    }

    #[test]
    fn lock_listing_and_patch_shape() {
        let nodes = vec![
            json!({"id": "n1", "egress_lock": true}),
            json!({"id": "n2", "egress_lock": false}),
        ];
        assert!(node_egress_locked(&nodes, "n1"));
        assert!(!node_egress_locked(&nodes, "n2"));
        assert!(!node_egress_locked(&nodes, "n3"));
        assert!(egress_lock_patch(&json!({"label": "x", "expected_updated_at": "v"})).is_none());
        let ok = egress_lock_patch(&json!({"egress_lock": true, "expected_updated_at": "v"}));
        assert_eq!(ok.unwrap().unwrap(), (true, "v".to_string()));
        for bad in [
            json!({"egress_lock": "yes", "expected_updated_at": "v"}),
            json!({"egress_lock": true}),
            json!({"egress_lock": true, "label": "x", "expected_updated_at": "v"}),
        ] {
            assert_eq!(
                egress_lock_patch(&bad).unwrap().unwrap_err().code,
                "invalid_node_patch"
            );
        }
        assert!(is_egress_lock_patch(
            &json!({"egress_lock": false, "expected_updated_at": "v"})
        ));
    }
}

/// Locks this Mac for real. Needs passwordless sudo and `VM2_EGRESS_LOCK_E2E=1`:
/// `cargo test -p vm2-cluster --lib e2e_this_mac -- --ignored --nocapture`.
/// Every outbound connection of every user is cut for about four minutes; a Drop guard and a
/// root watchdog restore `/etc/pf.conf` whatever happens.
#[cfg(all(test, target_os = "macos"))]
mod e2e_this_mac {
    use super::*;
    use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
    use std::process::Command;
    use std::time::Instant;

    const WATCHDOG_SECS: u32 = 420;

    fn root(script: &str) -> (bool, String) {
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(as_root(uid, script))
            .output()
            .expect("spawn sh");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    fn status() -> LockStatus {
        parse_status(&root(&status_script()).1)
    }

    fn tcp(ip: IpAddr, port: u16) -> bool {
        TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_secs(4)).is_ok()
    }

    fn udp_reply(ip: IpAddr, port: u16, payload: &[u8]) -> bool {
        let Ok(s) = UdpSocket::bind("0.0.0.0:0") else {
            return false;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        if s.send_to(payload, SocketAddr::new(ip, port)).is_err() {
            return false;
        }
        let mut buf = [0u8; 512];
        s.recv_from(&mut buf).is_ok()
    }

    fn dns_query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    fn ntp_query() -> Vec<u8> {
        let mut q = vec![0u8; 48];
        q[0] = 0x1b;
        q
    }

    /// The system resolver, bounded: a hang counts as a failure.
    fn resolves(name: &str) -> bool {
        let name = format!("{name}:443");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(
                name.to_socket_addrs()
                    .map(|mut a| a.next().is_some())
                    .unwrap_or(false),
            );
        });
        rx.recv_timeout(Duration::from_secs(8)).unwrap_or(false)
    }

    fn v4(name: &str) -> IpAddr {
        format!("{name}:443")
            .to_socket_addrs()
            .unwrap()
            .map(|a| a.ip())
            .find(IpAddr::is_ipv4)
            .unwrap()
    }

    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            let (ok, out) = root(&remove_script());
            println!("[cleanup] remove_script ok={ok} {}", out.trim());
        }
    }

    struct Report {
        start: Instant,
        failed: Vec<String>,
    }
    impl Report {
        fn check(&mut self, name: &str, ok: bool) {
            println!(
                "[{:>5.1}s] {} {name}",
                self.start.elapsed().as_secs_f32(),
                if ok { "PASS" } else { "FAIL" }
            );
            if !ok {
                self.failed.push(name.to_string());
            }
        }
        fn note(&self, msg: &str) {
            println!("[{:>5.1}s] .... {msg}", self.start.elapsed().as_secs_f32());
        }
    }

    fn wait_until(secs: u64, mut f: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        f()
    }

    #[test]
    #[ignore = "locks this Mac's network; run by hand with passwordless sudo"]
    fn lock_this_mac_for_real() {
        if std::env::var("VM2_EGRESS_LOCK_E2E").as_deref() != Ok("1") {
            println!("set VM2_EGRESS_LOCK_E2E=1 to run");
            return;
        }
        let mut r = Report {
            start: Instant::now(),
            failed: Vec::new(),
        };
        assert!(root("true").0, "passwordless sudo is required");

        let upstream = v4("example.com");
        let blocked = "1.1.1.1".parse::<IpAddr>().unwrap();
        let later = "8.8.4.4".parse::<IpAddr>().unwrap();
        let dns = "8.8.8.8".parse::<IpAddr>().unwrap();
        let ntp = v4("time.apple.com");
        r.note(&format!(
            "upstream {upstream}, blocked {blocked}, synced later {later}, ntp {ntp}"
        ));
        let base_dns = udp_reply(dns, 53, &dns_query());
        let base_ntp = udp_reply(ntp, 123, &ntp_query());
        r.check("baseline: upstream reachable", tcp(upstream, 443));
        r.check("baseline: 1.1.1.1:443 reachable", tcp(blocked, 443));
        r.check("baseline: 8.8.4.4:443 reachable", tcp(later, 443));
        r.note(&format!(
            "baseline: dns reply {base_dns}, ntp reply {base_ntp}"
        ));
        assert!(r.failed.is_empty(), "baseline failed: {:?}", r.failed);

        let ports = parse_ssh_ports(&root(&ssh_ports_script(0)).1);
        r.note(&format!("ssh ports {ports:?}"));
        let ports = if ports.is_empty() { vec![22] } else { ports };
        let ruleset = render_ruleset(&ports);
        let one = render_upstreams(&BTreeSet::from([upstream]));

        let _restore = Restore;
        let watchdog = format!(
            "nohup /bin/sh -c {} </dev/null >/dev/null 2>&1 &",
            shell_quote(&format!(
                "sleep {WATCHDOG_SECS}; if [ -f {RULESET_PATH} ] || [ -f {DAEMON_PATH} ]; then {}; fi",
                remove_script().replace('\n', "; ")
            ))
        );
        r.check("watchdog armed", root(&watchdog).0);

        // A: unconfirmed lock reverts by itself.
        let (ok, out) = root(&apply_script(&ruleset, &one, "e2e-a"));
        r.check(&format!("A apply ({})", out.trim()), ok);
        let st = status();
        r.check(
            &format!("A status active {st:?}"),
            st.active() && st.table == 1,
        );
        r.check("A upstream reachable", tcp(upstream, 443));
        r.check("A 1.1.1.1:443 blocked", !tcp(blocked, 443));
        r.check(
            "A DNS to 8.8.8.8 blocked",
            !udp_reply(dns, 53, &dns_query()),
        );
        r.check("A NTP blocked", !udp_reply(ntp, 123, &ntp_query()));
        r.check(
            "A system resolver fails",
            !resolves(&format!("vm2-e2e-{}.example.org", std::process::id())),
        );
        let gw = String::from_utf8_lossy(
            &Command::new("/bin/sh")
                .arg("-c")
                .arg("/sbin/route -n get default | awk '$1==\"gateway:\"{print $2}'")
                .output()
                .expect("route")
                .stdout,
        )
        .trim()
        .to_string();
        let table = root(&format!("/sbin/pfctl -t {GATEWAY_TABLE} -T show")).1;
        r.check(
            &format!("A gateway {gw} in <{GATEWAY_TABLE}> ({})", table.trim()),
            !gw.is_empty() && table.contains(&gw),
        );
        if let (Ok(port), Ok(ip)) = (
            std::env::var("VM2_EGRESS_LOCK_E2E_GW_PORT").map(|p| p.parse::<u16>().unwrap()),
            gw.parse::<IpAddr>(),
        ) {
            r.check(&format!("A gateway {ip}:{port} reachable"), tcp(ip, port));
        }
        r.note(&format!("A waiting for the {REVERT_AFTER_SECS}s revert"));
        let reverted = wait_until(u64::from(REVERT_AFTER_SECS) + 20, || tcp(blocked, 443));
        r.check(
            &format!(
                "A reverted without confirm at ~{:.0}s",
                r.start.elapsed().as_secs_f32()
            ),
            reverted,
        );
        let st = status();
        r.check(
            &format!("A after revert: no rules, no daemon {st:?}"),
            !st.rules && !st.daemon && !st.loaded,
        );

        // B: confirmed lock survives the timer, comes back after a flush, follows the table.
        let applied = Instant::now();
        let (ok, out) = root(&apply_script(&ruleset, &one, "e2e-b"));
        r.check(&format!("B apply ({})", out.trim()), ok);
        r.check("B confirm", root(&confirm_script("e2e-b")).0);
        r.check(
            "B second confirm fails (timer already cancelled)",
            !root(&confirm_script("e2e-b")).0,
        );
        r.check("B 1.1.1.1:443 blocked", !tcp(blocked, 443));
        let (ok, _) = root("/sbin/pfctl -q -f /etc/pf.conf");
        r.check("B flushed to /etc/pf.conf", ok && tcp(blocked, 443));
        let back = wait_until(u64::from(REASSERT_SECS) + 15, || status().rules);
        r.check("B daemon reloaded the lock", back && !tcp(blocked, 443));
        r.check("B upstream reachable after reload", tcp(upstream, 443));
        r.check("B 8.8.4.4:443 blocked before sync", !tcp(later, 443));
        let two = render_upstreams(&BTreeSet::from([upstream, later]));
        let (ok, out) = root(&sync_script(&two));
        r.check(
            &format!("B sync ({})", out.trim()),
            ok && status().table == 2,
        );
        r.check("B 8.8.4.4:443 reachable after sync", tcp(later, 443));
        r.check("B 1.1.1.1:443 still blocked", !tcp(blocked, 443));
        let left = Duration::from_secs(u64::from(REVERT_AFTER_SECS) + 10)
            .saturating_sub(applied.elapsed());
        r.note(&format!(
            "B waiting {}s past the revert deadline",
            left.as_secs()
        ));
        std::thread::sleep(left);
        let st = status();
        r.check(
            &format!("B still locked after the deadline {st:?}"),
            st.active() && !tcp(blocked, 443),
        );

        // C: unlock.
        let (ok, out) = root(&remove_script());
        r.check(&format!("C remove ({})", out.trim()), ok);
        let st = status();
        r.check(
            &format!("C status clear {st:?}"),
            !st.rules && !st.daemon && !st.loaded,
        );
        r.check("C 1.1.1.1:443 reachable", tcp(blocked, 443));
        r.check("C system resolver works", resolves("example.com"));
        if base_dns {
            r.check("C DNS to 8.8.8.8 works", udp_reply(dns, 53, &dns_query()));
        }
        r.note(&format!("done, {} failure(s)", r.failed.len()));
        assert!(r.failed.is_empty(), "failed: {:?}", r.failed);
    }
}
