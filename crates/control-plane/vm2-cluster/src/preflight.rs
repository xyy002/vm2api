//! Node preflight (`placement.mjs:360 preflightNode`, Linux nodes): SSH, Docker version /
//! architecture / memory, `/dev/kvm` for KVM slots, the private slot tree `<root>/vms`
//! (created 0700 — preflight is what makes a fresh node usable), free disk, root / sudo for
//! iptables, swap, and whether the slot image is present (a missing tag is only a warning:
//! slot creation builds it). macOS nodes get `preflight_darwin` instead (launchd, payload, and
//! the whole-Mac egress lock when it is on).

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use crate::error::ClusterError;
use crate::manager::ClusterManager;
use crate::placement::parse_memory_bytes;
use crate::remote_fs::run_remote;
use crate::ssh::session::shell_quote;

pub const MIN_DISK_KB: f64 = 3.0 * 1024.0 * 1024.0;

fn gib(bytes: f64) -> String {
    format!("{:.1} GiB", bytes / 1024f64.powi(3))
}

/// `slotImageCheck(ref, present)`.
pub fn slot_image_check(r: &str, present: bool) -> Value {
    json!({
        "id": "image", "ok": present, "level": "warn",
        "message": if present { format!("镜像 {r} 已就绪") } else { format!("镜像 {r} 未构建，创建槽位时自动构建（需几分钟）") },
    })
}

/// What the caller knows about the image and the routing.
pub struct PreflightInput<'a> {
    pub runtime_kvm: bool,
    /// `slotImageSpec(projectRoot, kernel, { runtime }).ref`, or the spec error.
    pub image_ref: Result<String, String>,
    /// `slotMemory(null, routing)`.
    pub slot_memory: &'a str,
    /// `normalizeVmConfig(routing.vm).allow_tcg`.
    pub allow_tcg: bool,
    /// Architectures the slot binaries exist for. Node: amd64 only ([`AMD64`]); the
    /// throwaway test node on an arm64 Mac passes its own (test seam, not a behaviour change).
    pub arches: &'a [&'a str],
}

/// `arch === 'x86_64' || arch === 'amd64'`.
pub const AMD64: &[&str] = &["x86_64", "amd64"];

/// `preflightNode(nodeId, { kernel, runtime })` → `{ node_id, ok, image, checks }`.
pub async fn preflight_node(
    mgr: &Arc<ClusterManager>,
    node_id: &str,
    input: &PreflightInput<'_>,
) -> Value {
    let mut checks: Vec<Value> = Vec::new();
    let mut add = |id: &str, ok: bool, level: &str, message: String| {
        checks.push(json!({"id": id, "ok": ok, "level": level, "message": message}));
    };
    let mut image = json!({"ref": input.image_ref.as_ref().ok(), "present": false, "job": null});
    let result = |checks: &Vec<Value>, image: &Value| {
        json!({
            "node_id": node_id,
            "ok": !checks.iter().any(|c| c["ok"] == json!(false) && c["level"] == json!("error")),
            "image": image,
            "checks": checks,
        })
    };
    let conn = match mgr.conn(node_id) {
        Ok(c) => {
            add("ssh", true, "error", "SSH 已连接".into());
            c
        }
        Err(e) => {
            add("ssh", false, "error", e.message);
            return result(&checks, &image);
        }
    };
    if mgr.node_platform(node_id).await == "darwin" {
        preflight_darwin(mgr, node_id, &conn, input, &mut checks).await;
        return result(&checks, &image);
    }
    let docker = crate::docker_ssh::node_engine(&conn, "");
    let info = async {
        let v = docker
            .request("GET", "/version", None, Duration::from_secs(10))
            .await?;
        let i = docker
            .request("GET", "/info", None, Duration::from_secs(15))
            .await?;
        let pv: Value = serde_json::from_slice(&v.body).unwrap_or(Value::Null);
        let pi: Value = serde_json::from_slice(&i.body).unwrap_or(Value::Null);
        if v.status != 200 || i.status != 200 {
            return Err(vm2_slot::docker_engine::EngineError {
                status: 502,
                code: "docker_api_error",
                message: vm2_slot::docker_engine::docker_message(if v.status != 200 {
                    &v
                } else {
                    &i
                }),
                http_status: Some(if v.status != 200 { v.status } else { i.status }),
            });
        }
        Ok((pv, pi))
    }
    .await;
    let info = match info {
        Ok((v, i)) => {
            add(
                "docker",
                true,
                "error",
                format!(
                    "Docker {}",
                    v.get("Version").and_then(Value::as_str).unwrap_or("null")
                ),
            );
            Some(i)
        }
        Err(e) => {
            add(
                "docker",
                false,
                "error",
                format!("Docker 不可用：{}", e.message),
            );
            None
        }
    };
    if let Some(i) = &info {
        let arch = i.get("Architecture").and_then(Value::as_str).unwrap_or("");
        add(
            "arch",
            input.arches.contains(&arch),
            "error",
            format!(
                "架构 {}（槽位二进制只有 amd64）",
                if arch.is_empty() { "未知" } else { arch }
            ),
        );
        let need = parse_memory_bytes(input.slot_memory);
        let total = i.get("MemTotal").and_then(Value::as_f64).unwrap_or(0.0);
        add(
            "memory",
            total >= need,
            "warn",
            format!("内存 {}，单槽上限 {}", gib(total), input.slot_memory),
        );
    }
    if input.runtime_kvm {
        let ok = run_remote(
            &*conn.session,
            "test -c /dev/kvm && test -r /dev/kvm && test -w /dev/kvm",
            Some(Duration::from_millis(10_000)),
            None,
        )
        .await
        .is_ok();
        if ok {
            add("kvm", true, "error", "节点 /dev/kvm 可用".into());
        } else if input.allow_tcg {
            add(
                "kvm",
                false,
                "warn",
                "节点无 /dev/kvm，将使用 TCG 软件模拟".into(),
            );
        } else {
            add("kvm", false, "error", "节点没有可用的 /dev/kvm".into());
        }
    }
    let host = match mgr.remote_host(node_id).await {
        Ok(h) => {
            let vms = format!("{}/vms", h.root);
            let script = format!(
                "umask 077 && mkdir -p {v} && chmod 700 {r} {v} && test -w {v}",
                v = shell_quote(&vms),
                r = shell_quote(&h.root)
            );
            match run_remote(
                &*conn.session,
                &script,
                Some(Duration::from_millis(15_000)),
                None,
            )
            .await
            {
                Ok(_) => {
                    add("hostd", true, "error", format!("槽位目录 {vms}"));
                    Some(h)
                }
                Err(e) => {
                    add(
                        "hostd",
                        false,
                        "error",
                        format!("槽位目录不可写：{}", e.message),
                    );
                    None
                }
            }
        }
        Err(e) => {
            add(
                "hostd",
                false,
                "error",
                format!("槽位目录不可写：{}", e.message),
            );
            None
        }
    };
    if let Some(h) = &host {
        let mut dirs = vec![h.root.clone()];
        if let Some(d) = info
            .as_ref()
            .and_then(|i| i.get("DockerRootDir"))
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
        {
            dirs.push(d.to_string());
        }
        let script = dirs
            .iter()
            .map(|d| format!("df -Pk {} | awk 'NR==2{{print $4}}'", shell_quote(d)))
            .collect::<Vec<_>>()
            .join("; ");
        match run_remote(
            &*conn.session,
            &script,
            Some(Duration::from_millis(15_000)),
            None,
        )
        .await
        {
            Ok(out) => {
                let free = out
                    .split_whitespace()
                    .map(|x| x.parse::<f64>().unwrap_or(f64::NAN))
                    .fold(f64::INFINITY, f64::min);
                add(
                    "disk",
                    free >= MIN_DISK_KB,
                    "warn",
                    format!("可用磁盘 {}", gib(free * 1024.0)),
                );
            }
            Err(e) => add(
                "disk",
                false,
                "warn",
                format!("无法读取磁盘：{}", e.message),
            ),
        }
        let root_or_sudo = h.uid == 0 || h.sudo;
        add(
            "sudo",
            root_or_sudo,
            "warn",
            if root_or_sudo {
                "iptables 可用（root / 免密 sudo）"
            } else {
                "SOCKS5 出口需要 root 或免密 sudo 写 iptables"
            }
            .into(),
        );
        match run_remote(
            &*conn.session,
            "awk '/^SwapTotal:/{print $2}' /proc/meminfo",
            Some(Duration::from_millis(10_000)),
            None,
        )
        .await
        {
            Ok(out) => {
                let kb = crate::ssh::text::js_trim(&out)
                    .parse::<f64>()
                    .unwrap_or(f64::NAN);
                let msg = if kb != 0.0 && !kb.is_nan() {
                    format!("Swap {}", gib(kb * 1024.0))
                } else {
                    "未开启 Swap".into()
                };
                add(
                    "swap",
                    kb * 1024.0 >= parse_memory_bytes(input.slot_memory),
                    "warn",
                    msg,
                );
            }
            Err(e) => add(
                "swap",
                false,
                "warn",
                format!("无法读取 Swap：{}", e.message),
            ),
        }
    }
    match &input.image_ref {
        Err(msg) => add("image", false, "error", msg.clone()),
        Ok(r) if info.is_some() && !r.is_empty() => match docker.image_id_or_null(r).await {
            Ok(id) => {
                image["present"] = json!(id.is_some());
                let c = slot_image_check(r, id.is_some());
                checks.push(c);
            }
            Err(e) => add("image", false, "error", e.message),
        },
        Ok(_) => {}
    }
    result(&checks, &image)
}

const DARWIN_SLOT_CHECKS: &str = concat!(
    "echo \"arch $(uname -m)\"\n",
    "echo \"macos $(sw_vers -productVersion 2>/dev/null)\"\n",
    "u=$(id -u); if launchctl print \"gui/$u\" >/dev/null 2>&1; then echo \"domain gui/$u\"; else echo \"domain none\"; fi\n",
    "echo \"mem $(sysctl -n hw.memsize)\"\n",
    // `sleep 0` = system sleep off; a sleeping Mac drops its SSH link and every slot on it.
    "echo \"sleep $(pmset -g 2>/dev/null | awk '$1==\"sleep\"{print $2; exit}')\"",
);

/// `preflightDarwin`: no Docker or image on a macOS node; the launchd domain, the darwin CRAG
/// payload, the socket path length and the sleep policy decide instead.
async fn preflight_darwin(
    mgr: &Arc<ClusterManager>,
    node_id: &str,
    conn: &crate::ssh::link::Conn,
    input: &PreflightInput<'_>,
    checks: &mut Vec<Value>,
) {
    let mut add = |id: &str, ok: bool, level: &str, message: String| {
        checks.push(json!({"id": id, "ok": ok, "level": level, "message": message}));
    };
    if input.runtime_kvm {
        add(
            "runtime",
            false,
            "error",
            "macOS 原生节点不运行 KVM 槽位".into(),
        );
    }
    let s = &*conn.session;
    let mut facts = std::collections::BTreeMap::<String, String>::new();
    match run_remote(
        s,
        DARWIN_SLOT_CHECKS,
        Some(Duration::from_millis(15_000)),
        None,
    )
    .await
    {
        Ok(out) => {
            for line in out.split('\n') {
                if let Some((k, v)) = line.split_once(' ').filter(|(k, _)| !k.is_empty()) {
                    facts.insert(k.to_string(), v.trim().to_string());
                }
            }
        }
        Err(e) => add(
            "macos",
            false,
            "error",
            format!("读取 macOS 信息失败：{}", e.message),
        ),
    }
    if let Some(arch) = facts.get("arch") {
        add(
            "arch",
            arch == "arm64",
            "error",
            format!("架构 {arch}（macOS 原生槽位只支持 Apple Silicon）"),
        );
    }
    if let Some(domain) = facts.get("domain") {
        let ok = domain != "none";
        let msg = if ok {
            match facts.get("macos").filter(|v| !v.is_empty()) {
                Some(v) => format!("launchd 域 {domain}（macOS {v}）"),
                None => format!("launchd 域 {domain}"),
            }
        } else {
            crate::native_slot::LAUNCHD_GUI_REQUIRED.to_string()
        };
        add("launchd", ok, "error", msg);
    }
    if let Some(mem) = facts.get("mem") {
        let total = mem.parse::<f64>().unwrap_or(0.0);
        add(
            "memory",
            total >= parse_memory_bytes(input.slot_memory),
            "warn",
            format!(
                "内存 {}，单槽建议 {}（launchd 不限制内存）",
                gib(total),
                input.slot_memory
            ),
        );
    }
    if let Some(sleep) = facts.get("sleep") {
        let off = sleep == "0";
        add(
            "sleep",
            off,
            "warn",
            if off {
                "系统不会自动休眠".into()
            } else {
                "系统会自动休眠：休眠期间节点离线、槽位不接请求（建议 sudo pmset -a sleep 0）"
                    .into()
            },
        );
    }
    let host = match mgr.remote_host(node_id).await {
        Ok(h) => {
            let vms = format!("{}/vms", h.root);
            let script = format!(
                "umask 077 && mkdir -p {v} && chmod 700 {r} {v} && test -w {v}",
                v = shell_quote(&vms),
                r = shell_quote(&h.root)
            );
            match run_remote(s, &script, Some(Duration::from_millis(15_000)), None).await {
                Ok(_) => {
                    add("hostd", true, "error", format!("槽位目录 {vms}"));
                    // Slot ids the panel generates are short; leave room for 32 characters.
                    let sock = format!("{vms}/{}/run/kernel.sock", "x".repeat(32));
                    add(
                        "socket_path",
                        sock.len() <= crate::native_slot::DARWIN_SUN_PATH_MAX,
                        "error",
                        format!("套接字路径长度 {} 字节（macOS 上限 103）", sock.len()),
                    );
                    Some(h)
                }
                Err(e) => {
                    add(
                        "hostd",
                        false,
                        "error",
                        format!("槽位目录不可写：{}", e.message),
                    );
                    None
                }
            }
        }
        Err(e) => {
            add(
                "hostd",
                false,
                "error",
                format!("槽位目录不可写：{}", e.message),
            );
            None
        }
    };
    if let Some(h) = host {
        let script = format!("df -Pk {} | awk 'NR==2{{print $4}}'", shell_quote(&h.root));
        match run_remote(s, &script, Some(Duration::from_millis(15_000)), None).await {
            Ok(out) => {
                let free = out.trim().parse::<f64>().unwrap_or(f64::NAN);
                add(
                    "disk",
                    free >= MIN_DISK_KB,
                    "warn",
                    format!("可用磁盘 {}", gib(free * 1024.0)),
                );
            }
            Err(e) => add(
                "disk",
                false,
                "warn",
                format!("无法读取磁盘：{}", e.message),
            ),
        }
    }
    match crate::native_slot::load_native_payload(mgr.darwin_payload_dir()).await {
        Ok(p) => add(
            "payload",
            true,
            "error",
            format!("darwin/arm64 CRAG 产物 {}", p.digest),
        ),
        Err(e) => add("payload", false, "error", e.message),
    }
    if mgr.node_egress_lock(node_id).await.unwrap_or(false) {
        let status = match mgr.remote_host(node_id).await {
            Ok(h) => crate::egress_lock::read_status(s, &h).await,
            Err(e) => Err(e),
        };
        match status {
            Ok(st) if st.active() => add(
                "egress_lock",
                true,
                "error",
                format!("整机出网锁生效：pf 已启用，放行 {} 个代理地址", st.table),
            ),
            Ok(st) => add(
                "egress_lock",
                false,
                "error",
                format!("整机出网锁未生效：{}", st.problems().join("，")),
            ),
            Err(e) => add(
                "egress_lock",
                false,
                "error",
                format!("无法检查整机出网锁：{}", e.message),
            ),
        }
    }
}

/// A failed preflight as the migration reports it.
pub fn preflight_failed() -> ClusterError {
    crate::migration::migration_error(
        "migration_preflight_failed",
        "目标节点预检未通过，请检查节点镜像和 KVM",
        409,
    )
}
