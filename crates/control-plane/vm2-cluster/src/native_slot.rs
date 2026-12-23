//! CRAG slots on macOS cluster nodes (`platform: darwin`): legacy `cluster/native-slot.mjs` and
//! `native-payload.mjs`, narrowed to the CRAG dataplane. Nothing here touches Docker: the slot
//! kernel `crag-v2-core` is a launchd job of the node's SSH user, driven with `launchctl` over the
//! node's SSH link.
//!
//! Node layout (the SSH user's HOME, no sudo):
//!
//! ```text
//! <root>/native/<digest>/{crag-v2-core,claude[,crag_cc_shm.node][,kin-proxy][,protocol_spec.json]}   payload, shared by slots
//! <root>/vms/<id>/cli-home   HOME and work dir of the kernel
//! <root>/vms/<id>/claude     CLAUDE_CONFIG_DIR (credentials, settings)
//! <root>/vms/<id>/run        kernel.json, worker.json, token, kernel.sock, crag-license/,
//!                            kin-proxy.{json,port} when bound to a SOCKS5 / HTTP exit
//! <root>/vms/<id>/{logs,tmp,launchd}
//! ```
//!
//! The plist stays inside the slot tree, not in `~/Library/LaunchAgents`, so launchd never loads
//! a second copy at login. Jobs live in the `gui/<uid>` domain, which exists only while the SSH
//! user is logged in at the console (a headless Mac mini needs automatic login).
//!
//! A slot bound to a SOCKS5 / HTTP exit gets a second job, `kin-proxy` listening on a loopback
//! port (explicit HTTP CONNECT) that forwards to the exit. kernel.json names that port with
//! `proxy_required`, and CRAG puts every Claude process under a Seatbelt profile that allows no
//! outbound connection except that port and the slot's Unix sockets. The forwarder dials the
//! exit by an IP the control plane resolved; on a node with the whole-Mac egress lock
//! ([`crate::egress_lock`]) pf allows only those addresses.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::Digest as _;
use vm2_slot::jscompat_local::json::JsValue;
use vm2_slot::kernel_config::DarwinCragPaths;

use crate::error::{ClusterError, ClusterResult};
use crate::js::{to_js, to_serde};
use crate::manager::ClusterManager;
use crate::node_boot::{BootResult, BootSession, BootState, NodeBootEnv, RelayPort, js_s};
use crate::node_files::{
    REMOTE_FILE_MODE, accept_remote_native_claude_setup, remote_slot_path, slot_file_set,
    write_timeout,
};
use crate::remote_fs::{NameRng, read_remote_file_no_follow, run_remote, write_remote_file};
use crate::remote_slot::NodeSession;
use crate::ssh::session::{SshSession, exec_collect, shell_quote};

/// `sockaddr_un.sun_path` is 104 bytes on macOS, including the terminating NUL.
pub const DARWIN_SUN_PATH_MAX: usize = 103;
const LOG_KEEP_BYTES: u64 = 1024 * 1024;
const LOG_ROTATE_BYTES: u64 = 8 * 1024 * 1024;
/// launchd SIGKILLs a job this long after the SIGTERM of `bootout`/`kickstart -k`.
const EXIT_TIMEOUT_SECS: u32 = 10;
/// `bootout` polls every 0.2 s; the label lingers until launchd has reaped the job, which can
/// take the whole ExitTimeOut when the kernel ignores SIGTERM (e.g. stuck in its handshake).
const BOOTOUT_WAIT_TRIES: u32 = (EXIT_TIMEOUT_SECS + 5) * 5;
/// `kickstart -k` waits for the old process to exit (up to the job's ExitTimeOut) first.
const LAUNCHCTL_TIMEOUT: Duration = Duration::from_secs(30);
const LABEL_PREFIX: &str = "com.vm2api.slot";
pub const LAUNCHD_GUI_REQUIRED: &str =
    "SSH 用户没有登录 macOS 图形界面：launchd 槽位需要该用户保持登录（Mac mini 请开启自动登录）";

/// Required darwin/arm64 payload files (`KIN_DARWIN_PAYLOAD_DIR`).
pub const NATIVE_PAYLOAD_FILES: [&str; 2] = ["crag-v2-core", "claude"];
/// The shared-memory addon of the `native_shm` transport (used when the build ships it).
pub const SHM_ADDON: &str = "crag_cc_shm.node";
/// The per-slot forwarder of a slot bound to a SOCKS5 / HTTP exit (optional in the payload; a
/// payload without it only runs slots on the node's own network).
pub const KIN_PROXY: &str = "kin-proxy";
/// What a `crag-v2-core` that enforces the egress lock for `proxy_required` carries (and prints
/// with `--print-capabilities`). Searched in the binary, never executed on the control plane.
pub const EGRESS_LOCK_CAPABILITY: &str = "darwin_egress_lock_v1";
/// Loopback ports for slot forwarders, below the macOS ephemeral range (49152+).
pub const PROXY_PORT_FIRST: u16 = 38000;
pub const PROXY_PORT_LAST: u16 = 38999;
const PROXY_PORT_FILE: &str = "kin-proxy.port";
const PROXY_CONFIG_FILE: &str = "kin-proxy.json";
/// Protocol spec the kernel loads instead of its embedded one (`CRAG_PROTOCOL_SPEC_PATH`).
/// CRAG 6.0.38+ embeds a spec for a Claude release whose darwin build cannot load the preload
/// adapter, so a Mac payload pins the spec of the Claude it ships.
pub const PROTOCOL_SPEC: &str = "protocol_spec.json";
const PROTOCOL_SPEC_MAX_BYTES: u64 = 4 * 1024 * 1024;
const COMPLETE_MARK: &str = ".complete";
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const FAT_MAGIC: u32 = 0xcafe_babe;
const MH_MAGIC_64: u32 = 0xfeed_facf;

/// `KIN_DARWIN_PAYLOAD_DIR`, else `<project>/payload/darwin-arm64`.
pub fn native_payload_dir(env_value: Option<&str>, project_root: &Path) -> PathBuf {
    match env_value.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => project_root.join("payload").join("darwin-arm64"),
    }
}

/// Thin arm64 Mach-O, or a universal binary with an arm64 slice.
pub fn is_darwin_arm64_macho(head: &[u8]) -> bool {
    let le = |i: usize| u32::from_le_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
    let be = |i: usize| u32::from_be_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
    if head.len() < 8 {
        return false;
    }
    if le(0) == MH_MAGIC_64 {
        return le(4) == CPU_TYPE_ARM64;
    }
    if be(0) != FAT_MAGIC {
        return false;
    }
    // Java class files share 0xcafebabe; their next word is a version, far above any arch count.
    let count = be(4) as usize;
    if count == 0 || count > 16 || head.len() < 8 + count * 20 {
        return false;
    }
    (0..count).any(|i| be(8 + i * 20) == CPU_TYPE_ARM64)
}

fn read_head(file: &Path) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(file)?;
    let mut head = vec![0u8; 8 + 16 * 20];
    let mut n = 0;
    while n < head.len() {
        match f.read(&mut head[n..])? {
            0 => break,
            k => n += k,
        }
    }
    head.truncate(n);
    Ok(head)
}

/// A validated local darwin payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePayload {
    /// `(name, source)` in publication order.
    pub files: Vec<(String, PathBuf)>,
    /// First 16 hex of the content digest; names the node-side directory.
    pub digest: String,
    /// `crag-v2-core` carries [`EGRESS_LOCK_CAPABILITY`].
    pub egress_lock: bool,
}

impl NativePayload {
    pub fn has(&self, name: &str) -> bool {
        self.files.iter().any(|(n, _)| n == name)
    }
}

type DigestMemo = (String, String, bool);

static DIGESTS: LazyLock<Mutex<HashMap<PathBuf, DigestMemo>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn missing(name: &str, src: &Path) -> ClusterError {
    ClusterError::new(
        500,
        "native_payload_missing",
        format!("缺少 darwin/arm64 产物 {name}（{}）", src.display()),
    )
}

fn invalid(name: &str, src: &Path) -> ClusterError {
    ClusterError::new(
        500,
        "native_payload_invalid",
        format!("{name} 不是 darwin/arm64 Mach-O：{}", src.display()),
    )
}

fn valid_protocol_spec(src: &Path, len: u64) -> bool {
    len <= PROTOCOL_SPEC_MAX_BYTES
        && std::fs::read(src)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| {
                v.get("claude_version")?
                    .as_str()
                    .map(|s| !s.trim().is_empty())
            })
            .unwrap_or(false)
}

/// `describeNativePayload`: every binary must be an arm64 Mach-O and an optional
/// [`PROTOCOL_SPEC`] a JSON spec naming its `claude_version`; the digest (and whether the
/// kernel enforces the egress lock) is cached on the files' path, size and mtime so a large
/// `claude` is hashed once per build.
pub fn describe_native_payload(dir: &Path) -> ClusterResult<NativePayload> {
    let mut files = Vec::new();
    let mut key = Vec::new();
    let names = NATIVE_PAYLOAD_FILES.iter().map(|n| (*n, true)).chain([
        (SHM_ADDON, false),
        (KIN_PROXY, false),
        (PROTOCOL_SPEC, false),
    ]);
    for (name, required) in names {
        let src = dir.join(name);
        let st = match std::fs::metadata(&src) {
            Ok(st) => st,
            Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(missing(name, &src)),
        };
        if !st.is_file() {
            return Err(missing(name, &src));
        }
        if name == PROTOCOL_SPEC {
            if !valid_protocol_spec(&src, st.len()) {
                return Err(ClusterError::new(
                    500,
                    "native_payload_invalid",
                    format!(
                        "{name} 不是有效的协议规格（需要含 claude_version 的 JSON）：{}",
                        src.display()
                    ),
                ));
            }
        } else if !read_head(&src).is_ok_and(|h| is_darwin_arm64_macho(&h)) {
            return Err(invalid(name, &src));
        }
        let mtime = st
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        key.push(format!("{}\0{}\0{mtime}", src.display(), st.len()));
        files.push((name.to_string(), src));
    }
    let key = key.join("\n");
    if let Some((k, d, lock)) = DIGESTS.lock().get(dir) {
        if *k == key {
            return Ok(NativePayload {
                files,
                digest: d.clone(),
                egress_lock: *lock,
            });
        }
    }
    let needle = EGRESS_LOCK_CAPABILITY.as_bytes();
    let finder = memchr::memmem::Finder::new(needle);
    let mut egress_lock = false;
    let mut hash = sha2::Sha256::new();
    hash.update(b"dataplane\0crag\0");
    for (name, src) in &files {
        hash.update(name.as_bytes());
        hash.update(b"\0");
        let mut f = std::fs::File::open(src).map_err(|_| missing(name, src))?;
        let mut buf = vec![0u8; 1 << 20];
        let scan = name == "crag-v2-core";
        // The previous chunk's last bytes, so a marker split across two reads is still found.
        let mut window = Vec::new();
        loop {
            let n = f.read(&mut buf).map_err(|_| missing(name, src))?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            if scan && !egress_lock {
                window.extend_from_slice(&buf[..n]);
                egress_lock = finder.find(&window).is_some();
                window.drain(..window.len().saturating_sub(needle.len() - 1));
            }
        }
    }
    let digest = hex::encode(hash.finalize())[..16].to_string();
    DIGESTS
        .lock()
        .insert(dir.to_path_buf(), (key, digest.clone(), egress_lock));
    Ok(NativePayload {
        files,
        digest,
        egress_lock,
    })
}

/// [`describe_native_payload`] off the async runtime: the first call hashes the whole build.
pub async fn load_native_payload(dir: &Path) -> ClusterResult<NativePayload> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || describe_native_payload(&dir))
        .await
        .unwrap_or_else(|e| {
            Err(ClusterError::new(
                500,
                "native_payload_invalid",
                format!("读取 darwin 产物失败：{e}"),
            ))
        })
}

/// Staging dirs untouched this long belong to an upload that was killed (control plane restart,
/// dropped link) before its own cleanup ran; a live upload adds a file well within it.
const STALE_STAGING_MINUTES: u32 = 60;

/// Create the private staging dir, first sweeping stale ones a killed upload left behind.
fn staging_prepare_script(root: &str, staging: &str) -> String {
    let native = shell_quote(&format!("{root}/native"));
    format!(
        "umask 022 && mkdir -p {native} && \
         {{ find {native} -mindepth 1 -maxdepth 1 -type d -name '*.tmp-*' \
         -mmin +{STALE_STAGING_MINUTES} -exec rm -rf {{}} + 2>/dev/null || true; }} && \
         mkdir {}",
        shell_quote(staging)
    )
}

/// `<root>/native/<digest>` exists on the node with a `.complete` mark: uploaded into a private
/// staging directory and renamed into place, so a slot never starts from half a payload.
pub async fn ensure_native_payload(
    s: &dyn SshSession,
    rng: &dyn NameRng,
    root: &str,
    payload: &NativePayload,
) -> ClusterResult<bool> {
    let target = format!("{root}/native/{}", payload.digest);
    let q = shell_quote(&target);
    let present = run_remote(
        s,
        &format!("test -f {q}/{COMPLETE_MARK} && echo yes || echo no"),
        Some(Duration::from_secs(10)),
        None,
    )
    .await?;
    if present.trim() == "yes" {
        return Ok(false);
    }
    let staging = format!("{target}.tmp-{}", rng.hex8());
    run_remote(
        s,
        &staging_prepare_script(root, &staging),
        Some(Duration::from_secs(15)),
        None,
    )
    .await?;
    let upload = async {
        let sftp = crate::gate::open_sftp(s).await?;
        for (name, src) in &payload.files {
            let data = tokio::fs::read(src).await.map_err(|_| missing(name, src))?;
            write_remote_file(
                &*sftp,
                rng,
                &format!("{staging}/{name}"),
                &data,
                if name == PROTOCOL_SPEC { 0o644 } else { 0o755 },
                None,
                Some(write_timeout(data.len() as u64)),
            )
            .await?;
        }
        let mark = format!("{}\n", payload.digest);
        write_remote_file(
            &*sftp,
            rng,
            &format!("{staging}/{COMPLETE_MARK}"),
            mark.as_bytes(),
            0o644,
            None,
            None,
        )
        .await?;
        // A concurrent start may publish the same digest (an identical copy) between the test
        // and the rename; `mv` then lands the staging dir inside the target, so that stray copy
        // is removed. A target without its mark is a leftover and is replaced.
        let nested = format!(
            "{target}/{}",
            staging.rsplit('/').next().unwrap_or_default()
        );
        run_remote(
            s,
            &[
                format!("if [ -e {q} ] && [ ! -f {q}/{COMPLETE_MARK} ]; then rm -rf {q}; fi"),
                format!(
                    "if [ -e {q} ]; then rm -rf {st}; else mv {st} {q}; fi",
                    st = shell_quote(&staging)
                ),
                format!("rm -rf {}", shell_quote(&nested)),
                format!("test -f {q}/{COMPLETE_MARK}"),
            ]
            .join("\n"),
            Some(Duration::from_secs(15)),
            Some("native_payload_publish_failed"),
        )
        .await
    }
    .await;
    if let Err(e) = upload {
        let _ = run_remote(
            s,
            &format!("rm -rf {}", shell_quote(&staging)),
            Some(Duration::from_secs(15)),
            None,
        )
        .await;
        return Err(e);
    }
    Ok(true)
}

/// Node-side paths of one slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePaths {
    pub slot: DarwinCragPaths,
    pub logs: String,
    pub tmp: String,
    pub launchd: String,
}

impl NativePaths {
    pub fn new(root: &str, vm_id: &str, digest: &str) -> Self {
        let slot = DarwinCragPaths::new(root, vm_id, digest);
        Self {
            logs: format!("{}/logs", slot.dir),
            tmp: format!("{}/tmp", slot.dir),
            launchd: format!("{}/launchd", slot.dir),
            slot,
        }
    }
}

/// The node-side paths a native slot's runtime record names (`remote_dir`, `payload_digest`),
/// so a later kernel.json rewrite keeps them.
pub fn darwin_paths_of(vm: &JsValue) -> Option<DarwinCragPaths> {
    let rt = vm.get("runtime")?;
    let field = |k: &str| {
        rt.get(k)
            .filter(|v| v.truthy())
            .map(JsValue::to_js_string)
            .unwrap_or_default()
    };
    if field("host") != "native" {
        return None;
    }
    let id = vm.get("id").map(JsValue::to_js_string).unwrap_or_default();
    let digest = field("payload_digest");
    let dir = field("remote_dir");
    let root = dir.strip_suffix(&format!("/vms/{id}"))?;
    if id.is_empty() || digest.is_empty() || root.is_empty() {
        return None;
    }
    let mut paths = DarwinCragPaths::new(root, &id, &digest);
    paths.proxy_port = rt
        .get("proxy_port")
        .and_then(|v| match v {
            JsValue::Number(n) => Some(*n),
            _ => None,
        })
        .filter(|n| n.fract() == 0.0 && (1.0..=65535.0).contains(n))
        .map(|n| n as u16);
    Some(paths)
}

pub fn kernel_label(vm_id: &str) -> String {
    format!("{LABEL_PREFIX}.{vm_id}.kernel")
}

pub fn proxy_label(vm_id: &str) -> String {
    format!("{LABEL_PREFIX}.{vm_id}.proxy")
}

fn xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn plist_value(v: &Value, indent: usize, out: &mut Vec<String>) {
    let pad = "  ".repeat(indent);
    match v {
        Value::Bool(b) => out.push(format!("{pad}<{b}/>")),
        Value::Number(n) => out.push(format!(
            "{pad}<integer>{}</integer>",
            n.as_i64()
                .unwrap_or_else(|| n.as_f64().unwrap_or(0.0).trunc() as i64)
        )),
        Value::Array(a) => {
            out.push(format!("{pad}<array>"));
            for x in a {
                plist_value(x, indent + 1, out);
            }
            out.push(format!("{pad}</array>"));
        }
        Value::Object(m) => {
            out.push(format!("{pad}<dict>"));
            for (k, x) in m {
                out.push(format!("{pad}  <key>{}</key>", xml(k)));
                plist_value(x, indent + 1, out);
            }
            out.push(format!("{pad}</dict>"));
        }
        Value::String(s) => out.push(format!("{pad}<string>{}</string>", xml(s))),
        Value::Null => out.push(format!("{pad}<string></string>")),
    }
}

/// `renderPlist(dict)`.
pub fn render_plist(dict: &Value) -> String {
    let mut lines = vec![
        r#"<?xml version="1.0" encoding="UTF-8"?>"#.to_string(),
        r#"<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">"#.to_string(),
        r#"<plist version="1.0">"#.to_string(),
    ];
    plist_value(dict, 0, &mut lines);
    lines.push("</plist>".into());
    lines.push(String::new());
    lines.join("\n")
}

/// The kernel job: `crag-v2-core --gateway-worker --config <run>/kernel.json`, restarted by
/// launchd at most every 10 s, SIGKILL 10 s after SIGTERM (the grace `docker stop` gives).
pub fn kernel_plist(vm: &JsValue, p: &NativePaths, payload: &NativePayload) -> Value {
    let id = js_s(vm, "id");
    let dir = &p.slot.payload;
    let mut env = json!({
        "HOME": p.slot.home,
        "CLAUDE_CONFIG_DIR": p.slot.claude,
        "TMPDIR": format!("{}/", p.tmp),
        "TZ": js_s(vm, "timezone"),
        "LANG": js_s(vm, "locale"),
        "PATH": format!("{dir}:/usr/bin:/bin:/usr/sbin:/sbin"),
        "KIN_VM_ID": id,
        "KIN_VM_NAME": vm2_slot::naming::display_name(&id),
        "KIN_VM_OS": "macos",
    });
    if payload.has(SHM_ADDON) {
        env["CRAG_SHM_ADDON_PATH"] = json!(format!("{dir}/{SHM_ADDON}"));
    }
    if payload.has(PROTOCOL_SPEC) {
        env["CRAG_PROTOCOL_SPEC_PATH"] = json!(format!("{dir}/{PROTOCOL_SPEC}"));
    }
    let log = format!("{}/kernel.log", p.logs);
    json!({
        "Label": kernel_label(&id),
        "ProgramArguments": [
            format!("{dir}/crag-v2-core"),
            "--gateway-worker",
            "--config",
            format!("{}/kernel.json", p.slot.run),
        ],
        "EnvironmentVariables": env,
        "WorkingDirectory": p.slot.home,
        "Umask": 0o077,
        "ProcessType": "Standard",
        "RunAtLoad": true,
        "KeepAlive": true,
        "ThrottleInterval": 10,
        "ExitTimeOut": EXIT_TIMEOUT_SECS,
        "StandardOutPath": log,
        "StandardErrorPath": log,
    })
}

/// The forwarder job of a slot bound to a SOCKS5 / HTTP exit: `kin-proxy --config
/// <run>/kin-proxy.json`, restarted by launchd at most every 2 s (the kernel's Claude traffic has
/// no other way out while it is down).
pub fn proxy_plist(vm: &JsValue, p: &NativePaths) -> Value {
    let id = js_s(vm, "id");
    let log = format!("{}/proxy.log", p.logs);
    json!({
        "Label": proxy_label(&id),
        "ProgramArguments": [
            format!("{}/{KIN_PROXY}", p.slot.payload),
            "--config",
            format!("{}/{PROXY_CONFIG_FILE}", p.slot.run),
        ],
        "EnvironmentVariables": {
            "HOME": p.slot.home,
            "TMPDIR": format!("{}/", p.tmp),
            "KIN_VM_ID": id,
        },
        "WorkingDirectory": p.slot.run,
        "Umask": 0o077,
        "ProcessType": "Standard",
        "RunAtLoad": true,
        "KeepAlive": true,
        "ThrottleInterval": 2,
        "ExitTimeOut": EXIT_TIMEOUT_SECS,
        "StandardOutPath": log,
        "StandardErrorPath": log,
    })
}

/// `run/kin-proxy.json`: one exit, explicit HTTP CONNECT on the slot's loopback port and no
/// transparent or DNS listener (CRAG reaches the exit only through `proxy_url`).
pub fn proxy_config(proxy_id: &str, upstream: &str, port: u16) -> String {
    let cfg = json!({
        "proxy_id": proxy_id,
        "proxy_url": upstream,
        "listen_http": format!("127.0.0.1:{port}"),
    });
    format!(
        "{}\n",
        serde_json::to_string_pretty(&cfg).unwrap_or_default()
    )
}

/// The exit a slot's forwarder dials: `Ok(None)` = the node's own network, `Ok(Some((proxy_id,
/// url)))` = a SOCKS5 / HTTP exit this payload can lock Claude to.
pub fn native_upstream(
    vm: &JsValue,
    payload: &NativePayload,
    ipv6_enabled: bool,
) -> Result<Option<(String, String)>, (&'static str, String)> {
    let proxy = vm.get("proxy");
    if vm2_slot::naming::is_local_egress_proxy(proxy) {
        return Ok(None);
    }
    if let Some(b) = vm2_slot::socks::proxy_blocked_reason(proxy, ipv6_enabled) {
        return Err((b, b.to_string()));
    }
    let id = proxy
        .and_then(|p| p.get("id"))
        .filter(|v| v.truthy())
        .map(JsValue::to_js_string)
        .unwrap_or_default();
    let url = vm2_slot::socks::bound_proxy_url(proxy, ipv6_enabled).unwrap_or_default();
    if id.is_empty() || url.is_empty() {
        return Err((
            "proxy_required",
            "槽位没有绑定可用出口（本机网络或 SOCKS5 / HTTP 代理），拒绝不经代理出网".into(),
        ));
    }
    if !payload.has(KIN_PROXY) {
        return Err((
            "native_proxy_unsupported",
            format!("darwin 产物缺少 {KIN_PROXY}，macOS 槽位只能用节点本机网络出口"),
        ));
    }
    if !payload.egress_lock {
        return Err((
            "native_proxy_unsupported",
            format!(
                "darwin 产物里的 crag-v2-core 不支持出口锁（{EGRESS_LOCK_CAPABILITY}），不能保证 Claude 全部走代理，请换用新版内核"
            ),
        ));
    }
    Ok(Some((id, url)))
}

/// Pick the slot's forwarder port under a node-wide lock: the slot keeps the port it has unless
/// another slot's `kin-proxy.port` names it too; a new one is the first port in
/// [PROXY_PORT_FIRST, PROXY_PORT_LAST] no slot names and nothing listens on.
pub fn allocate_proxy_port_script(root: &str, p: &NativePaths) -> String {
    format!(
        r#"set -u
vms={vms}
f={f}
lock={lock}
mkdir -p {native}
i=0
while ! mkdir "$lock" 2>/dev/null; do
  i=$((i+1))
  # A holder killed mid-allocation leaves the lock behind; an allocation takes well under 10 s.
  if [ $i -ge 100 ]; then rm -rf "$lock"; i=0; fi
  sleep 0.1
done
trap 'rmdir "$lock" 2>/dev/null' EXIT
taken=$(find "$vms" -mindepth 3 -maxdepth 3 -name {name} ! -path "$f" -exec cat {{}} + 2>/dev/null)
used() {{ printf '%s
' "$taken" | grep -qx "$1"; }}
cur=$(tr -d ' 
' < "$f" 2>/dev/null)
case "$cur" in ''|*[!0-9]*) cur=0 ;; esac
if [ "$cur" -ge {first} ] && [ "$cur" -le {last} ] && ! used "$cur"; then echo "$cur"; exit 0; fi
p={first}
while [ $p -le {last} ]; do
  if ! used $p && ! /usr/bin/nc -z -G 1 127.0.0.1 $p >/dev/null 2>&1; then
    umask 077
    printf '%s
' $p > "$f"
    echo $p
    exit 0
  fi
  p=$((p+1))
done
exit 1"#,
        vms = shell_quote(&format!("{root}/vms")),
        f = shell_quote(&format!("{}/{PROXY_PORT_FILE}", p.slot.run)),
        lock = shell_quote(&format!("{root}/native/.proxy-port.lock")),
        native = shell_quote(&format!("{root}/native")),
        name = PROXY_PORT_FILE,
        first = PROXY_PORT_FIRST,
        last = PROXY_PORT_LAST,
    )
}

async fn allocate_proxy_port(
    s: &dyn SshSession,
    root: &str,
    p: &NativePaths,
) -> ClusterResult<u16> {
    let out = run_remote(
        s,
        &allocate_proxy_port_script(root, p),
        Some(Duration::from_secs(60)),
        Some("native_proxy_port_failed"),
    )
    .await?;
    out.trim()
        .parse::<u16>()
        .ok()
        .filter(|n| (PROXY_PORT_FIRST..=PROXY_PORT_LAST).contains(n))
        .ok_or_else(|| {
            ClusterError::new(
                502,
                "native_proxy_port_failed",
                format!("节点上没有可用的代理端口（{PROXY_PORT_FIRST}-{PROXY_PORT_LAST}）"),
            )
        })
}

/// Wait until the slot's forwarder job is the only listener on its port, so the kernel never
/// starts against a port some other process answers.
pub fn proxy_listening_script(domain: &str, label: &str, port: u16) -> String {
    format!(
        r#"t={t}
i=0
while :; do
  pid=$(launchctl print "$t" 2>/dev/null | awk -F' = ' '/^	pid = /{{print $2; exit}}')
  l=$(/usr/sbin/lsof -nP -iTCP:{port} -sTCP:LISTEN -t 2>/dev/null | sort -u | tr '
' ' ')
  if [ -n "$pid" ] && [ "$l" = "$pid " ]; then exit 0; fi
  i=$((i+1))
  if [ $i -ge 50 ]; then echo "port {port}: listeners [$l], kin-proxy pid [$pid]" >&2; exit 1; fi
  sleep 0.2
done"#,
        t = shell_quote(&format!("{domain}/{label}")),
    )
}

/// `launchctl print <domain>/<label>` as read here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceStatus {
    /// `running` | `stopped` | `missing` | `unknown`.
    pub state: &'static str,
    pub pid: Option<i64>,
}

/// `parseLaunchctlPrint(stdout, code)`. The format is undocumented; only the long-stable
/// top-level `state` and `pid` lines are read.
pub fn parse_launchctl_print(text: &str, code: Option<i64>) -> ServiceStatus {
    if code == Some(113) || text.to_lowercase().contains("could not find service") {
        return ServiceStatus {
            state: "missing",
            pid: None,
        };
    }
    let field = |name: &str| {
        text.lines().find_map(|l| {
            l.strip_prefix('\t')
                .and_then(|r| r.strip_prefix(name))
                .and_then(|r| r.strip_prefix(" = "))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
    };
    let state = field("state");
    ServiceStatus {
        state: match state.as_deref() {
            Some("running") => "running",
            Some(_) => "stopped",
            None => "unknown",
        },
        pid: field("pid")
            .and_then(|p| p.parse::<i64>().ok())
            .filter(|p| *p > 0),
    }
}

static DOMAINS: LazyLock<Mutex<HashMap<u64, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The SSH user's `gui/<uid>` domain: a non-root user can bootstrap jobs only there.
pub async fn launchd_domain(s: &dyn SshSession) -> ClusterResult<String> {
    if let Some(d) = DOMAINS.lock().get(&s.conn_id()) {
        return Ok(d.clone());
    }
    let out = run_remote(
        s,
        r#"u=$(id -u); if launchctl print "gui/$u" >/dev/null 2>&1; then echo "gui/$u"; else echo none; fi"#,
        Some(LAUNCHCTL_TIMEOUT),
        None,
    )
    .await?;
    let domain = out.trim().to_string();
    let ok = domain
        .strip_prefix("gui/")
        .is_some_and(|u| !u.is_empty() && u.bytes().all(|b| b.is_ascii_digit()));
    if !ok {
        return Err(ClusterError::new(
            409,
            "launchd_gui_required",
            LAUNCHD_GUI_REQUIRED,
        ));
    }
    let mut domains = DOMAINS.lock();
    // Keyed by connection, so every reconnect adds an entry; keep the map bounded.
    if domains.len() >= 256 {
        domains.clear();
    }
    domains.insert(s.conn_id(), domain.clone());
    Ok(domain)
}

pub async fn service_status(
    s: &dyn SshSession,
    domain: &str,
    label: &str,
) -> ClusterResult<ServiceStatus> {
    let r = exec_collect(
        s,
        &format!(
            "launchctl print {}",
            shell_quote(&format!("{domain}/{label}"))
        ),
        LAUNCHCTL_TIMEOUT,
        1 << 20,
    )
    .await?;
    Ok(parse_launchctl_print(
        &format!("{}\n{}", r.stdout, r.stderr),
        r.code,
    ))
}

/// Remove a job and wait until launchd has let go of the label (bootout returns early).
async fn bootout(s: &dyn SshSession, domain: &str, label: &str) -> ClusterResult<()> {
    let t = shell_quote(&format!("{domain}/{label}"));
    let script = [
        format!("launchctl bootout {t} >/dev/null 2>&1 || true"),
        format!("i=0; while launchctl print {t} >/dev/null 2>&1; do"),
        format!("  i=$((i+1)); [ $i -ge {BOOTOUT_WAIT_TRIES} ] && exit 1; sleep 0.2"),
        "done".into(),
    ]
    .join("\n");
    run_remote(
        s,
        &script,
        Some(LAUNCHCTL_TIMEOUT),
        Some("launchd_bootout_failed"),
    )
    .await?;
    Ok(())
}

async fn bootstrap(s: &dyn SshSession, domain: &str, plist: &str) -> ClusterResult<()> {
    run_remote(
        s,
        &format!(
            "launchctl bootstrap {} {}",
            shell_quote(domain),
            shell_quote(plist)
        ),
        Some(LAUNCHCTL_TIMEOUT),
        Some("launchd_bootstrap_failed"),
    )
    .await?;
    Ok(())
}

async fn kickstart(s: &dyn SshSession, domain: &str, label: &str) -> ClusterResult<()> {
    run_remote(
        s,
        &format!(
            "launchctl kickstart -k {}",
            shell_quote(&format!("{domain}/{label}"))
        ),
        Some(LAUNCHCTL_TIMEOUT),
        Some("launchd_kickstart_failed"),
    )
    .await?;
    Ok(())
}

/// A changed plist is booted out and bootstrapped again (launchd keeps the loaded copy
/// otherwise), a missing job is bootstrapped, `restart` bounces a loaded one in place.
async fn apply_service(
    s: &dyn SshSession,
    domain: &str,
    label: &str,
    plist: &str,
    changed: bool,
    restart: bool,
) -> ClusterResult<&'static str> {
    let status = service_status(s, domain, label).await?;
    if status.state != "missing" && changed {
        bootout(s, domain, label).await?;
    }
    if status.state == "missing" || changed {
        bootstrap(s, domain, plist).await?;
        return Ok("loaded");
    }
    if restart || status.state != "running" {
        kickstart(s, domain, label).await?;
        return Ok("restarted");
    }
    Ok("unchanged")
}

/// Write a private (0600) file when its bytes differ; `Ok(true)` = changed.
async fn publish_if_changed(
    s: &dyn SshSession,
    rng: &dyn NameRng,
    path: &str,
    body: &str,
) -> ClusterResult<bool> {
    let current = read_remote_file_no_follow(s, path, None)
        .await
        .ok()
        .flatten();
    if current.as_deref() == Some(body.as_bytes()) {
        return Ok(false);
    }
    let sftp = crate::gate::open_sftp(s).await?;
    write_remote_file(&*sftp, rng, path, body.as_bytes(), 0o600, None, None).await?;
    Ok(true)
}

/// The private slot tree; launchd appends forever, so a log past 8 MiB keeps its newest 1 MiB.
pub fn prepare_slot_tree_script(p: &NativePaths) -> String {
    let dirs = [
        &p.slot.dir,
        &p.slot.home,
        &p.slot.claude,
        &p.slot.run,
        &p.logs,
        &p.tmp,
        &p.launchd,
    ]
    .iter()
    .map(|d| shell_quote(d))
    .collect::<Vec<_>>()
    .join(" ");
    let mut script = format!("umask 077 && mkdir -p {dirs} && chmod 700 {dirs}");
    for log in ["kernel.log", "proxy.log"] {
        let f = shell_quote(&format!("{}/{log}", p.logs));
        script.push_str(&format!(
            "\nif [ -f {f} ] && [ $(wc -c < {f}) -gt {LOG_ROTATE_BYTES} ]; then tail -c {LOG_KEEP_BYTES} {f} > {f}.tmp && cat {f}.tmp > {f}; rm -f {f}.tmp; fi"
        ));
    }
    script
}

pub fn assert_socket_paths(p: &NativePaths) -> ClusterResult<()> {
    for name in ["kernel.sock", "worker.sock"] {
        let sock = format!("{}/{name}", p.slot.run);
        if sock.len() > DARWIN_SUN_PATH_MAX {
            return Err(ClusterError::new(
                409,
                "native_socket_path_too_long",
                format!(
                    "套接字路径超过 macOS 上限 {DARWIN_SUN_PATH_MAX} 字节：{sock}（请换用 HOME 更短的 SSH 用户）"
                ),
            ));
        }
    }
    Ok(())
}

/// `ioreg -rd1 -c IOPlatformExpertDevice`: the CRAG darwin kernel binds L1 to the sha256 of
/// the first `IOPlatformUUID` exactly as ioreg prints it.
pub const PLATFORM_UUID_COMMAND: &str = "/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice";

pub fn parse_platform_uuid(out: &str) -> Option<String> {
    let line = out.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    let (_, value) = line.split_once('=')?;
    let uuid = value.trim().trim_matches('"').to_string();
    let ok =
        (16..=64).contains(&uuid.len()) && uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    ok.then_some(uuid)
}

pub async fn read_platform_uuid(s: &dyn SshSession) -> ClusterResult<String> {
    let out = run_remote(
        s,
        PLATFORM_UUID_COMMAND,
        Some(Duration::from_secs(15)),
        None,
    )
    .await?;
    parse_platform_uuid(&out).ok_or_else(|| {
        ClusterError::new(
            502,
            "native_platform_uuid_failed",
            "无法读取 Mac 的 IOPlatformUUID",
        )
    })
}

const LICENSE_FILES: [&str; 2] = ["device.json", "registration.code"];

/// Mirror the slot's L1 files into the node's `run/crag-license` (0600; files the control plane
/// no longer has are removed there too).
pub async fn push_native_license(
    s: &dyn SshSession,
    rng: &dyn NameRng,
    license_dir: &str,
    files: &[(String, String)],
) -> ClusterResult<()> {
    let sftp = crate::gate::open_sftp(s).await?;
    for (name, body) in files {
        if !LICENSE_FILES.contains(&name.as_str()) {
            continue;
        }
        write_remote_file(
            &*sftp,
            rng,
            &format!("{license_dir}/{name}"),
            body.as_bytes(),
            0o600,
            None,
            None,
        )
        .await?;
    }
    let stale: Vec<String> = LICENSE_FILES
        .iter()
        .filter(|n| !files.iter().any(|(f, _)| f == *n))
        .map(|n| shell_quote(&format!("{license_dir}/{n}")))
        .collect();
    if !stale.is_empty() {
        run_remote(
            s,
            &format!("rm -f {}", stale.join(" ")),
            Some(Duration::from_secs(15)),
            None,
        )
        .await?;
    }
    Ok(())
}

/// Why `vm` cannot run on a macOS node, as `(code, message)`.
pub fn native_unsupported(vm: &JsValue, routing: &JsValue) -> Option<(&'static str, &'static str)> {
    if vm2_slot::kind::is_codex_vm(vm) {
        return Some((
            "native_codex_unsupported",
            "macOS 原生节点暂不支持 Codex 槽位",
        ));
    }
    if vm2_slot::kind::is_kvm_runtime(vm) {
        return Some(("native_kvm_unsupported", "macOS 原生节点不运行 KVM 槽位"));
    }
    if vm2_slot::engine::resolve_kernel_dataplane(vm, routing) != Some("crag") {
        return Some((
            "native_dataplane_unsupported",
            "macOS 原生节点只运行 CRAG 槽位",
        ));
    }
    None
}

fn fail(code: &str, error: impl Into<String>) -> BootResult {
    BootResult::fail(code, error)
}

fn from_err(e: &ClusterError) -> BootResult {
    BootResult::from_err(e)
}

struct ProxyJob {
    label: String,
    plist_path: String,
    plist_changed: bool,
    config_changed: bool,
    port: u16,
}

struct Configured {
    p: NativePaths,
    digest: String,
    domain: String,
    relays: (String, String),
    label: String,
    plist_path: String,
    changed: bool,
    proxy: Option<ProxyJob>,
}

/// `pushSlotFiles` for a macOS slot: no wrap / CRAG / KVM payload pushes (the launchd service
/// runs the node-wide darwin payload), files owned by the SSH user, and a kernel.json is only
/// published when it names the slot's node socket.
pub async fn push_native_slot_files(
    bs: &BootSession<'_>,
    st: &BootState,
    env: &dyn NodeBootEnv,
    vm: &JsValue,
    sets: &[&str],
) -> ClusterResult<Vec<String>> {
    let id = vm_id(vm);
    let dir = crate::manager::remote_slot_dir(&bs.ns.host, &id);
    st.prepared
        .ensure(&*bs.ns.conn.session, &dir, &id, None)
        .await?;
    let run = format!("{dir}/run");
    let home = format!("{dir}/cli-home");
    push_native_files(bs, env, &id, &dir, &run, &home, sets).await
}

async fn push_run_and_seed(
    bs: &BootSession<'_>,
    env: &dyn NodeBootEnv,
    id: &str,
    p: &NativePaths,
) -> ClusterResult<()> {
    push_native_files(
        bs,
        env,
        id,
        &p.slot.dir,
        &p.slot.run,
        &p.slot.home,
        &["run", "seed"],
    )
    .await
    .map(|_| ())
}

async fn push_native_files(
    bs: &BootSession<'_>,
    env: &dyn NodeBootEnv,
    id: &str,
    dir: &str,
    run: &str,
    home: &str,
    sets: &[&str],
) -> ClusterResult<Vec<String>> {
    let s = &*bs.ns.conn.session;
    let local = env.project_root().join("vms").join(id);
    let mut pushed = Vec::new();
    for rel in sets.iter().flat_map(|s| slot_file_set(s)) {
        let Ok(data) = std::fs::read(local.join(rel)) else {
            continue;
        };
        if rel == "run/kernel.json" {
            let cfg: Value = serde_json::from_slice(&data).unwrap_or(Value::Null);
            // Only the CRAG v2 config carries the node paths; anything else would point the
            // kernel at container paths that do not exist on a Mac.
            if cfg.get("socket_path").and_then(Value::as_str)
                != Some(format!("{run}/kernel.sock").as_str())
            {
                return Err(ClusterError::new(
                    409,
                    "native_crag_v2_required",
                    "macOS 原生节点只运行 CRAG v2 内核，kernel.json 未指向节点路径",
                ));
            }
            accept_remote_native_claude_setup(s, bs.rng, dir, None, home).await?;
        }
        let sftp = crate::gate::open_sftp(s).await?;
        write_remote_file(
            &*sftp,
            bs.rng,
            &format!("{dir}/{}", remote_slot_path(rel)),
            &data,
            REMOTE_FILE_MODE,
            None,
            None,
        )
        .await?;
        pushed.push(rel.to_string());
    }
    Ok(pushed)
}

#[allow(clippy::too_many_arguments)]
async fn configure(
    mgr: &ClusterManager,
    bs: &BootSession<'_>,
    st: &BootState,
    env: &dyn NodeBootEnv,
    relays: &dyn RelayPort,
    vm: &mut JsValue,
) -> Result<Configured, BootResult> {
    let e = |e: ClusterError| from_err(&e);
    if let Some((code, msg)) = native_unsupported(vm, &env.routing()) {
        return Err(fail(code, msg));
    }
    *vm = crate::node_boot::stamped_vm(vm);
    let id = js_s(vm, "id");
    let host = &bs.ns.host;
    if host.platform != "darwin" {
        return Err(fail(
            "node_platform_mismatch",
            format!("节点 {} 不是 macOS，不能按原生方式管理槽位", bs.ns.node_id),
        ));
    }
    let s = &*bs.ns.conn.session;
    let payload = load_native_payload(mgr.darwin_payload_dir())
        .await
        .map_err(e)?;
    let upstream =
        native_upstream(vm, &payload, env.ipv6_enabled()).map_err(|(code, msg)| fail(code, msg))?;
    let locked = mgr.node_egress_lock(&bs.ns.node_id).await.map_err(e)?;
    if locked {
        if upstream.is_none() {
            return Err(from_err(&crate::egress_lock::locked_local_exit()));
        }
        crate::egress_lock::assert_root_or_sudo(host).map_err(e)?;
    }
    // The forwarder dials the proxy by IP: a locked Mac has no DNS, and pf allows addresses.
    let upstream = match upstream {
        Some((proxy_id, url)) => Some((
            proxy_id,
            crate::egress_lock::resolve_proxy_url(&url, env.ipv6_enabled())
                .await
                .map_err(e)?,
        )),
        None => None,
    };
    ensure_native_payload(s, bs.rng, &host.root, &payload)
        .await
        .map_err(e)?;
    let mut p = NativePaths::new(&host.root, &id, &payload.digest);
    assert_socket_paths(&p).map_err(e)?;
    let domain = launchd_domain(s).await.map_err(e)?;
    run_remote(
        s,
        &prepare_slot_tree_script(&p),
        Some(Duration::from_secs(20)),
        None,
    )
    .await
    .map_err(e)?;
    st.prepared
        .ensure(s, &p.slot.dir, &id, None)
        .await
        .map_err(e)?;
    if upstream.is_some() {
        p.slot.proxy_port = Some(allocate_proxy_port(s, &host.root, &p).await.map_err(e)?);
    } else {
        let run = |f: &str| shell_quote(&format!("{}/{f}", p.slot.run));
        let plist = shell_quote(&format!("{}/{}.plist", p.launchd, proxy_label(&id)));
        run_remote(
            s,
            &format!(
                "rm -f {} {} {plist}",
                run(PROXY_PORT_FILE),
                run(PROXY_CONFIG_FILE)
            ),
            Some(Duration::from_secs(10)),
            None,
        )
        .await
        .map_err(e)?;
    }
    let relay_paths = relays.ensure(&bs.ns.node_id, &id).await.map_err(e)?;
    env.write_native_worker_files(vm, &p.slot)
        .map_err(|m| fail("native_slot_failed", m))?;
    env.ensure_machine_id(vm);
    push_run_and_seed(bs, env, &id, &p).await.map_err(e)?;
    crate::node_boot::reconcile_slot_credentials(bs, st, env, vm)
        .await
        .map_err(e)?;
    let uuid = read_platform_uuid(s).await.map_err(e)?;
    match env.native_crag_license(vm, &uuid) {
        Ok(files) => push_native_license(s, bs.rng, &p.slot.license_dir(), &files)
            .await
            .map_err(e)?,
        // The kernel reports the missing licence itself; the slot still comes up.
        Err(msg) => tracing::warn!(vm = %id, error = %msg, "[native] CRAG licence not published"),
    }
    let label = kernel_label(&id);
    let plist_path = format!("{}/{label}.plist", p.launchd);
    let body = render_plist(&kernel_plist(vm, &p, &payload));
    let changed = publish_if_changed(s, bs.rng, &plist_path, &body)
        .await
        .map_err(e)?;
    let proxy = match (&upstream, p.slot.proxy_port) {
        (Some((proxy_id, url)), Some(port)) => {
            let label = proxy_label(&id);
            let plist_path = format!("{}/{label}.plist", p.launchd);
            let body = render_plist(&proxy_plist(vm, &p));
            let plist_changed = publish_if_changed(s, bs.rng, &plist_path, &body)
                .await
                .map_err(e)?;
            let config = proxy_config(proxy_id, url, port);
            let config_path = format!("{}/{PROXY_CONFIG_FILE}", p.slot.run);
            let config_changed = publish_if_changed(s, bs.rng, &config_path, &config)
                .await
                .map_err(e)?;
            Some(ProxyJob {
                label,
                plist_path,
                plist_changed,
                config_changed,
                port,
            })
        }
        _ => None,
    };
    if locked {
        crate::egress_lock::sync_allowlist(s, host, &bs.ns.node_id)
            .await
            .map_err(e)?;
    }
    Ok(Configured {
        p,
        digest: payload.digest,
        domain,
        relays: relay_paths,
        label,
        plist_path,
        changed,
        proxy,
    })
}

fn apply_native_runtime(
    env: &dyn NodeBootEnv,
    bs: &BootSession<'_>,
    vm: &mut JsValue,
    c: &Configured,
    kernel: &ServiceStatus,
) {
    let id = js_s(vm, "id");
    let local_run = env.project_root().join("vms").join(&id).join("run");
    let mut rt = vm.get("runtime").map(to_serde).unwrap_or(Value::Null);
    if !rt.is_object() {
        rt = json!({});
    }
    let fields = json!({
        "type": vm2_slot::kind::runtime_kind(vm).as_str(),
        "host": "native",
        "node_id": bs.ns.node_id,
        "container": null,
        "container_id": null,
        "pid": kernel.pid,
        "ip": null,
        "network": null,
        "network_mode": "host",
        "started_at": vm2_slot::jscompat_local::time::iso_from_ms(env.now_ms()),
        "image": null,
        "hostname": null,
        "os": "macOS",
        "user": format!("{}:{}", bs.ns.host.uid, bs.ns.host.gid),
        "worker": "rust",
        "worker_socket": c.relays.1,
        "kernel_socket": c.relays.0,
        "worker_run_dir": local_run.to_string_lossy(),
        "worker_token_file": local_run.join("internal.token").to_string_lossy(),
        "egress": if c.proxy.is_some() { "proxy" } else { "local" },
        "egress_container": null,
        "proxy_port": c.proxy.as_ref().map(|x| x.port),
        "remote_dir": c.p.slot.dir,
        "payload_digest": c.digest,
        "launchd": {
            "domain": c.domain,
            "kernel": c.label,
            "proxy": c.proxy.as_ref().map(|x| x.label.clone()),
        },
        "stopped": false,
    });
    if let (Some(o), Some(f)) = (rt.as_object_mut(), fields.as_object()) {
        for (k, v) in f {
            o.insert(k.clone(), v.clone());
        }
    }
    if let JsValue::Object(o) = vm {
        o.set("runtime", to_js(&rt));
    }
}

/// Start (or with `reload`, republish and bounce) a CRAG slot on a macOS node. A running
/// kernel with an unchanged plist is left alone unless `recreate`.
#[allow(clippy::too_many_arguments)]
pub async fn start_native_slot(
    mgr: &ClusterManager,
    bs: &BootSession<'_>,
    st: &BootState,
    env: &dyn NodeBootEnv,
    relays: &dyn RelayPort,
    vm: &mut JsValue,
    recreate: bool,
    reload: bool,
) -> BootResult {
    let c = match configure(mgr, bs, st, env, relays, vm).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let s = &*bs.ns.conn.session;
    let run = async {
        // The forwarder first: a kernel bound to an exit must never come up without it.
        match &c.proxy {
            Some(px) => {
                apply_service(
                    s,
                    &c.domain,
                    &px.label,
                    &px.plist_path,
                    px.plist_changed,
                    px.config_changed || recreate || reload,
                )
                .await?;
                run_remote(
                    s,
                    &proxy_listening_script(&c.domain, &px.label, px.port),
                    Some(LAUNCHCTL_TIMEOUT),
                    Some("native_proxy_unready"),
                )
                .await?;
            }
            None => bootout(s, &c.domain, &proxy_label(&js_s(vm, "id"))).await?,
        }
        let before = service_status(s, &c.domain, &c.label).await?;
        let applied = apply_service(
            s,
            &c.domain,
            &c.label,
            &c.plist_path,
            c.changed,
            recreate || reload,
        )
        .await?;
        let kernel = service_status(s, &c.domain, &c.label).await?;
        Ok::<_, ClusterError>((before, applied, kernel))
    };
    let (before, applied, kernel) = match run.await {
        Ok(x) => x,
        Err(err) => {
            // launchd may still hold the previous plist; without the file the next start
            // sees a change again and reloads the job instead of trusting it.
            let stale: Vec<String> = [
                c.changed.then_some(&c.plist_path),
                c.proxy
                    .as_ref()
                    .filter(|px| px.plist_changed)
                    .map(|px| &px.plist_path),
            ]
            .into_iter()
            .flatten()
            .map(|path| shell_quote(path))
            .collect();
            if !stale.is_empty() {
                let _ = run_remote(
                    s,
                    &format!("rm -f {}", stale.join(" ")),
                    Some(Duration::from_secs(10)),
                    None,
                )
                .await;
            }
            return from_err(&err);
        }
    };
    apply_native_runtime(env, bs, vm, &c, &kernel);
    let action = if reload {
        if before.state == "running" {
            "reloaded"
        } else {
            "started"
        }
    } else if applied == "unchanged" {
        "already-running"
    } else if before.state == "missing" {
        "created"
    } else {
        "started"
    };
    BootResult {
        ok: true,
        action: action.into(),
        code: None,
        error: None,
        runtime: vm.get("runtime").map(to_serde),
    }
}

async fn native_session(mgr: &Arc<ClusterManager>, node: &str) -> ClusterResult<NodeSession> {
    let s = NodeSession::open(mgr, node).await?;
    if s.host.platform != "darwin" {
        return Err(ClusterError::new(
            409,
            "node_platform_mismatch",
            format!("节点 {node} 不是 macOS，不能按原生方式管理槽位"),
        ));
    }
    Ok(s)
}

fn vm_id(vm: &JsValue) -> String {
    vm.get("id").map(JsValue::to_js_string).unwrap_or_default()
}

/// Kernel job status of a native slot.
pub async fn native_status(
    mgr: &Arc<ClusterManager>,
    node: &str,
    vm_id: &str,
) -> ClusterResult<ServiceStatus> {
    let ns = native_session(mgr, node).await?;
    let s = &*ns.conn.session;
    let domain = launchd_domain(s).await?;
    service_status(s, &domain, &kernel_label(vm_id)).await
}

/// Bring a loaded native kernel job up for the kernel supervisor: launchd owns the process, so
/// a start only kicks the job (`restart` bounces a running one). The job is loaded by the boot.
pub async fn kick_native_kernel(
    mgr: &Arc<ClusterManager>,
    node: &str,
    vm_id: &str,
    restart: bool,
) -> ClusterResult<()> {
    let ns = native_session(mgr, node).await?;
    let s = &*ns.conn.session;
    let domain = launchd_domain(s).await?;
    let label = kernel_label(vm_id);
    let status = service_status(s, &domain, &label).await?;
    if status.state == "missing" {
        return Err(ClusterError::new(
            409,
            "native_slot_not_loaded",
            format!("槽位 {vm_id} 的 launchd 任务未加载，请先启动槽位"),
        ));
    }
    if restart || status.state != "running" {
        kickstart(s, &domain, &label).await?;
    }
    Ok(())
}

/// `stopNativeSlot(vm)` → `{ ok, action: absent | stopped }`.
pub async fn stop_native_slot(mgr: &Arc<ClusterManager>, node: &str, vm: &JsValue) -> Value {
    let r: ClusterResult<Value> = async {
        let ns = native_session(mgr, node).await?;
        let s = &*ns.conn.session;
        let domain = launchd_domain(s).await?;
        let label = kernel_label(&vm_id(vm));
        let was = service_status(s, &domain, &label).await?;
        bootout(s, &domain, &label).await?;
        bootout(s, &domain, &proxy_label(&vm_id(vm))).await?;
        Ok(json!({"ok": true, "action": if was.state == "missing" { "absent" } else { "stopped" }}))
    }
    .await;
    r.unwrap_or_else(|e| crate::remote_slot::failure(&e))
}

/// `destroyNativeSlot(vm)`: the job, the node-side slot tree and the local relays;
/// `teardownConfirmed` only after all of that.
pub async fn destroy_native_slot(mgr: &Arc<ClusterManager>, node: &str, vm: &JsValue) -> Value {
    let r: ClusterResult<Value> = async {
        let ns = native_session(mgr, node).await?;
        let s = &*ns.conn.session;
        let domain = launchd_domain(s).await?;
        let id = vm_id(vm);
        let label = kernel_label(&id);
        let was = service_status(s, &domain, &label).await?;
        bootout(s, &domain, &label).await?;
        bootout(s, &domain, &proxy_label(&id)).await?;
        crate::remote_slot::remove_remote_slot_dir(&ns, &id).await?;
        mgr.drop_slot_relays(&id);
        if mgr.node_egress_lock(node).await.unwrap_or(false) {
            // A stale address left allowed is harmless next to a failed delete.
            if let Err(err) = crate::egress_lock::sync_allowlist(s, &ns.host, node).await {
                tracing::warn!(node, vm = %id, error = %err.message, "[egress-lock] allowlist not refreshed after slot delete");
            }
        }
        Ok(json!({"ok": true, "action": if was.state == "missing" { "absent" } else { "removed" }, "teardownConfirmed": true}))
    }
    .await;
    r.unwrap_or_else(|e| crate::remote_slot::failure(&e))
}

/// The `IOPlatformUUID` of a macOS node (the CRAG L1 machine binding of its slots).
pub async fn node_platform_uuid(mgr: &Arc<ClusterManager>, node: &str) -> ClusterResult<String> {
    let ns = native_session(mgr, node).await?;
    read_platform_uuid(&*ns.conn.session).await
}

/// Copy a slot's L1 files to `<root>/vms/<id>/run/crag-license` on its macOS node (the
/// directory is created private when the slot has not started there yet).
pub async fn publish_node_license(
    mgr: &Arc<ClusterManager>,
    node: &str,
    vm_id: &str,
    files: &[(String, String)],
) -> ClusterResult<()> {
    let ns = native_session(mgr, node).await?;
    let s = &*ns.conn.session;
    let dir = crate::manager::remote_slot_dir(&ns.host, vm_id);
    let license_dir = format!("{dir}/run/crag-license");
    let script = format!(
        "umask 077 && mkdir -p {d}/run && chmod 700 {d} {d}/run && {}",
        crate::remote_fs::private_directories_script(std::slice::from_ref(&license_dir), None),
        d = shell_quote(&dir)
    );
    run_remote(s, &script, Some(Duration::from_secs(20)), None).await?;
    push_native_license(s, &crate::remote_fs::OsRng, &license_dir, files).await
}

/// `refreshNativeSlotPayload`: a new darwin build is a new digest, so the plist changes and a
/// running slot is restarted onto it. Same result shape as the Docker refresh.
#[allow(clippy::too_many_arguments)]
pub async fn refresh_native_slot_payload(
    mgr: &ClusterManager,
    bs: &BootSession<'_>,
    st: &BootState,
    env: &dyn NodeBootEnv,
    relays: &dyn RelayPort,
    vm: &mut JsValue,
    recreate: bool,
) -> Value {
    let id = vm_id(vm);
    let node_id = bs.ns.node_id.clone();
    let digest = match load_native_payload(mgr.darwin_payload_dir()).await {
        Ok(p) => p.digest,
        Err(e) => {
            return json!({"id": id, "node_id": node_id, "ok": false, "code": e.code, "error": e.message});
        }
    };
    let current = vm
        .get("runtime")
        .and_then(|r| r.get("payload_digest"))
        .map(JsValue::to_js_string)
        .unwrap_or_default();
    let changed = current != digest;
    let running = recreate && js_s(vm, "status") == "running";
    if !changed || !running {
        return json!({"id": id, "node_id": node_id, "ok": true, "image": null, "kernel_changed": changed,
            "restarted": false, "kernel": {"ok": true, "skipped": true, "reason": if changed { "vm_stopped" } else { "unchanged" }}});
    }
    let boot = start_native_slot(mgr, bs, st, env, relays, vm, false, false).await;
    if !boot.ok {
        return json!({"id": id, "node_id": node_id, "ok": false, "code": boot.code, "error": boot.error, "image": null});
    }
    json!({"id": id, "node_id": node_id, "ok": true, "image": null, "kernel_changed": true, "restarted": true,
        "kernel": {"ok": true, "action": boot.action}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_prepare_sweeps_only_stale_staging_dirs() {
        let base = std::env::temp_dir().join(format!("vm2-native-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root with space");
        let native = root.join("native");
        for d in ["aaaa.tmp-old", "bbbb.tmp-fresh", "cccc"] {
            std::fs::create_dir_all(native.join(d)).unwrap();
        }
        std::fs::write(native.join("dddd.tmp-file"), b"x").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(2 * 3600);
        for p in ["aaaa.tmp-old", "cccc", "dddd.tmp-file"] {
            std::fs::File::open(native.join(p))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        let root_s = root.to_str().unwrap();
        let staging = format!("{root_s}/native/eeee.tmp-new");
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(staging_prepare_script(root_s, &staging))
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let mut left: Vec<String> = std::fs::read_dir(&native)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            ["bbbb.tmp-fresh", "cccc", "dddd.tmp-file", "eeee.tmp-new"]
        );
        // A second upload of the same staging name must still fail rather than share the dir.
        let again = std::process::Command::new("sh")
            .arg("-c")
            .arg(staging_prepare_script(root_s, &staging))
            .output()
            .unwrap();
        assert!(!again.status.success());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn launchctl_print_states() {
        let running = "gui/501/com.vm2api.slot.vm-1.kernel = {\n\tactive count = 1\n\tpath = /x.plist\n\tstate = running\n\n\tprogram = /p/crag-v2-core\n\truns = 3\n\tpid = 4242\n\tlast exit code = 0\n\t\tstate = nested\n}\n";
        assert_eq!(
            parse_launchctl_print(running, Some(0)),
            ServiceStatus {
                state: "running",
                pid: Some(4242),
            }
        );
        let stopped =
            "x = {\n\tstate = not running\n\truns = 1\n\tlast exit code = 78: EX_CONFIG\n}\n";
        let s = parse_launchctl_print(stopped, Some(0));
        assert_eq!(s.state, "stopped");
        assert_eq!(s.pid, None);
        let gone = "Bad request.\nCould not find service \"x\" in domain for user gui: 501\n";
        assert_eq!(parse_launchctl_print(gone, Some(113)).state, "missing");
        assert_eq!(parse_launchctl_print("", Some(113)).state, "missing");
        assert_eq!(parse_launchctl_print("garbage", Some(0)).state, "unknown");
    }

    #[test]
    fn platform_uuid_is_read_as_ioreg_prints_it() {
        let out = "+-o J316sAP  <class IOPlatformExpertDevice>\n    {\n      \"IOPlatformSerialNumber\" = \"ABC\"\n      \"IOPlatformUUID\" = \"6016F2BF-9F32-54D5-AD7E-329F10AF4C30\"\n      \"IOPlatformUUID\" = \"00000000-0000-0000-0000-000000000000\"\n    }\n";
        assert_eq!(
            parse_platform_uuid(out).as_deref(),
            Some("6016F2BF-9F32-54D5-AD7E-329F10AF4C30")
        );
        assert_eq!(parse_platform_uuid("\"IOPlatformUUID\" = \"$(rm)\""), None);
        assert_eq!(parse_platform_uuid("nothing"), None);
    }

    #[test]
    fn plist_runs_crag_core_with_node_paths() {
        let vm =
            to_js(&json!({"id": "vm-a&b", "timezone": "Asia/Shanghai", "locale": "zh_CN.UTF-8"}));
        let p = NativePaths::new("/Users/n/.vm2api", "vm-a&b", "0123456789abcdef");
        let payload = |names: &[&str]| NativePayload {
            files: names
                .iter()
                .map(|n| (n.to_string(), PathBuf::from(n)))
                .collect(),
            digest: "0123456789abcdef".into(),
            egress_lock: false,
        };
        let full = payload(&["crag-v2-core", "claude", SHM_ADDON, PROTOCOL_SPEC]);
        let body = render_plist(&kernel_plist(&vm, &p, &full));
        assert!(body.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist"));
        assert!(
            body.contains("<key>Label</key>\n  <string>com.vm2api.slot.vm-a&amp;b.kernel</string>")
        );
        assert!(body.contains("<string>/Users/n/.vm2api/native/0123456789abcdef/crag-v2-core</string>\n    <string>--gateway-worker</string>\n    <string>--config</string>\n    <string>/Users/n/.vm2api/vms/vm-a&amp;b/run/kernel.json</string>"));
        assert!(body.contains("<key>CRAG_SHM_ADDON_PATH</key>\n    <string>/Users/n/.vm2api/native/0123456789abcdef/crag_cc_shm.node</string>"));
        assert!(body.contains("<key>CRAG_PROTOCOL_SPEC_PATH</key>\n    <string>/Users/n/.vm2api/native/0123456789abcdef/protocol_spec.json</string>"));
        assert!(body.contains("<key>Umask</key>\n  <integer>63</integer>"));
        assert!(body.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(body.contains(
            "<key>TMPDIR</key>\n    <string>/Users/n/.vm2api/vms/vm-a&amp;b/tmp/</string>"
        ));
        assert!(body.ends_with("</plist>\n"));
        let without = render_plist(&kernel_plist(
            &vm,
            &p,
            &payload(&["crag-v2-core", "claude"]),
        ));
        assert!(!without.contains("CRAG_SHM_ADDON_PATH"));
        assert!(!without.contains("CRAG_PROTOCOL_SPEC_PATH"));
    }

    #[test]
    fn proxy_job_forwards_the_slot_port_to_its_exit() {
        let vm = to_js(&json!({"id": "vm-1"}));
        let p = NativePaths::new("/Users/n/.vm2api", "vm-1", "0123456789abcdef");
        let body = render_plist(&proxy_plist(&vm, &p));
        assert!(body.contains("<string>com.vm2api.slot.vm-1.proxy</string>"));
        assert!(body.contains("<string>/Users/n/.vm2api/native/0123456789abcdef/kin-proxy</string>\n    <string>--config</string>\n    <string>/Users/n/.vm2api/vms/vm-1/run/kin-proxy.json</string>"));
        assert!(body.contains("<key>StandardErrorPath</key>\n  <string>/Users/n/.vm2api/vms/vm-1/logs/proxy.log</string>"));
        let cfg: Value = serde_json::from_str(&proxy_config(
            "px-1",
            "socks5h://u:p@203.0.113.9:1080",
            38001,
        ))
        .unwrap();
        assert_eq!(
            cfg,
            json!({"proxy_id": "px-1", "proxy_url": "socks5h://u:p@203.0.113.9:1080", "listen_http": "127.0.0.1:38001"})
        );
        assert!(prepare_slot_tree_script(&p).contains("/logs/proxy.log'"));
    }

    #[test]
    fn upstream_needs_a_bound_exit_kin_proxy_and_the_egress_lock() {
        let payload = |names: &[&str], egress_lock: bool| NativePayload {
            files: names
                .iter()
                .map(|n| (n.to_string(), PathBuf::from(n)))
                .collect(),
            digest: "d".into(),
            egress_lock,
        };
        let full = payload(&["crag-v2-core", "claude", KIN_PROXY], true);
        let vm = |proxy: Value| to_js(&json!({"id": "vm-1", "proxy": proxy}));
        let local = vm(json!({"id": "px-local-mac", "scheme": "local", "host": "local"}));
        assert_eq!(native_upstream(&local, &full, false), Ok(None));
        let socks = vm(json!({"id": "px-1", "url": "socks5://u:p@203.0.113.9:1080"}));
        assert_eq!(
            native_upstream(&socks, &full, false),
            Ok(Some((
                "px-1".into(),
                "socks5h://u:p@203.0.113.9:1080".into()
            )))
        );
        let code = |vm: &JsValue, p: &NativePayload| native_upstream(vm, p, false).unwrap_err().0;
        assert_eq!(code(&vm(Value::Null), &full), "proxy_required");
        assert_eq!(code(&vm(json!({"id": "px-1"})), &full), "proxy_required");
        assert_eq!(
            code(&socks, &payload(&["crag-v2-core", "claude"], true)),
            "native_proxy_unsupported"
        );
        assert_eq!(
            code(
                &socks,
                &payload(&["crag-v2-core", "claude", KIN_PROXY], false)
            ),
            "native_proxy_unsupported"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn proxy_ports_are_unique_per_node_and_sticky_per_slot() {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let root = base.join(format!("vm2-native-ports-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let root_s = root.to_string_lossy().to_string();
        let alloc = |id: &str| {
            let p = NativePaths::new(&root_s, id, "d");
            std::fs::create_dir_all(&p.slot.run).unwrap();
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(allocate_proxy_port_script(&root_s, &p))
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<u16>()
                .unwrap()
        };
        // Something already listens on the first free port: it is skipped.
        let busy = std::net::TcpListener::bind(("127.0.0.1", PROXY_PORT_FIRST)).ok();
        let a = alloc("vm-a");
        let b = alloc("vm-b");
        assert_ne!(a, b);
        assert!((PROXY_PORT_FIRST..=PROXY_PORT_LAST).contains(&a));
        if busy.is_some() {
            assert_ne!(a, PROXY_PORT_FIRST);
        }
        assert_eq!(alloc("vm-a"), a);
        // A copied slot tree that names another slot's port gets a new one.
        std::fs::write(root.join("vms/vm-b/run/kin-proxy.port"), format!("{a}\n")).unwrap();
        let b2 = alloc("vm-b");
        assert!(b2 != a);
        assert!(!root.join("native/.proxy-port.lock").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn macho_detection() {
        let mut thin = vec![0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01];
        assert!(is_darwin_arm64_macho(&thin));
        thin[4] = 0x07; // x86_64
        assert!(!is_darwin_arm64_macho(&thin));
        let mut fat = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2];
        fat.extend([0x01, 0, 0, 0x07].iter().chain(&[0u8; 16]));
        fat.extend([0x01, 0, 0, 0x0c].iter().chain(&[0u8; 16]));
        assert!(is_darwin_arm64_macho(&fat));
        let java = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
        assert!(!is_darwin_arm64_macho(&java));
        assert!(!is_darwin_arm64_macho(b"\x7fELF\x02\x01\x01\x00"));
    }

    #[test]
    fn payload_digest_and_validation() {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = base.join(format!("vm2-native-payload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let macho = |tail: &[u8]| {
            let mut b = vec![0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01];
            b.extend_from_slice(tail);
            b
        };
        std::fs::write(dir.join("crag-v2-core"), macho(b"core")).unwrap();
        let err = describe_native_payload(&dir).unwrap_err();
        assert_eq!(err.code, "native_payload_missing");
        std::fs::write(dir.join("claude"), b"#!/bin/sh\n").unwrap();
        assert_eq!(
            describe_native_payload(&dir).unwrap_err().code,
            "native_payload_invalid"
        );
        std::fs::write(dir.join("claude"), macho(b"claude")).unwrap();
        std::fs::write(dir.join(KIN_PROXY), b"#!/bin/sh\n").unwrap();
        assert_eq!(
            describe_native_payload(&dir).unwrap_err().code,
            "native_payload_invalid"
        );
        std::fs::remove_file(dir.join(KIN_PROXY)).unwrap();
        let a = describe_native_payload(&dir).unwrap();
        assert_eq!(a.digest.len(), 16);
        assert!(!a.has(SHM_ADDON));
        assert!(!a.egress_lock);
        let mut h = sha2::Sha256::new();
        h.update(b"dataplane\0crag\0crag-v2-core\0");
        h.update(macho(b"core"));
        h.update(b"claude\0");
        h.update(macho(b"claude"));
        assert_eq!(a.digest, hex::encode(h.finalize())[..16]);
        std::fs::write(dir.join(SHM_ADDON), macho(b"shm")).unwrap();
        let b = describe_native_payload(&dir).unwrap();
        assert!(b.has(SHM_ADDON));
        assert_ne!(a.digest, b.digest);
        std::fs::write(dir.join(PROTOCOL_SPEC), b"{\"claude_version\": \"\"}").unwrap();
        assert_eq!(
            describe_native_payload(&dir).unwrap_err().code,
            "native_payload_invalid"
        );
        std::fs::write(
            dir.join(PROTOCOL_SPEC),
            b"{\"claude_version\": \"2.1.337\"}",
        )
        .unwrap();
        let c = describe_native_payload(&dir).unwrap();
        assert_eq!(c.files.last().map(|(n, _)| n.as_str()), Some(PROTOCOL_SPEC));
        assert_ne!(b.digest, c.digest);
        std::fs::write(dir.join(KIN_PROXY), macho(b"proxy")).unwrap();
        let d = describe_native_payload(&dir).unwrap();
        assert!(d.has(KIN_PROXY));
        assert_eq!(d.files.last().map(|(n, _)| n.as_str()), Some(PROTOCOL_SPEC));
        assert_ne!(c.digest, d.digest);
        // The capability marker straddling the 1 MiB read boundary is still found.
        let mut core = macho(&[]);
        core.resize((1 << 20) - 7, 0);
        core.extend_from_slice(EGRESS_LOCK_CAPABILITY.as_bytes());
        core.extend_from_slice(b"\0tail");
        std::fs::write(dir.join("crag-v2-core"), &core).unwrap();
        assert!(describe_native_payload(&dir).unwrap().egress_lock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_paths_round_trip() {
        let vm = to_js(
            &json!({"id": "vm-1", "runtime": {"host": "native", "remote_dir": "/Users/n/.vm2api/vms/vm-1", "payload_digest": "0123456789abcdef"}}),
        );
        let p = darwin_paths_of(&vm).unwrap();
        assert_eq!(
            p,
            DarwinCragPaths::new("/Users/n/.vm2api", "vm-1", "0123456789abcdef")
        );
        let proxied = to_js(
            &json!({"id": "vm-1", "runtime": {"host": "native", "remote_dir": "/Users/n/.vm2api/vms/vm-1", "payload_digest": "0123456789abcdef", "proxy_port": 38002}}),
        );
        assert_eq!(darwin_paths_of(&proxied).unwrap().proxy_port, Some(38002));
        let docker =
            to_js(&json!({"id": "vm-1", "runtime": {"host": "node", "remote_dir": "/r/vms/vm-1"}}));
        assert!(darwin_paths_of(&docker).is_none());
    }

    #[test]
    fn socket_path_limit() {
        let short = NativePaths::new("/Users/n/.vm2api", &"x".repeat(32), "0123456789abcdef");
        assert!(assert_socket_paths(&short).is_ok());
        let long = NativePaths::new(
            &format!("/Users/{}/.vm2api", "u".repeat(60)),
            &"x".repeat(32),
            "d",
        );
        assert_eq!(
            assert_socket_paths(&long).unwrap_err().code,
            "native_socket_path_too_long"
        );
    }

    #[test]
    fn only_crag_slots() {
        let routing = to_js(&json!({}));
        let local = json!({"id": "px-local"});
        let ok = to_js(&json!({"id": "vm-1", "dataplane": "crag", "proxy": local}));
        assert_eq!(native_unsupported(&ok, &routing), None);
        let wrap = to_js(&json!({"id": "vm-1", "dataplane": "wrap", "proxy": local}));
        assert_eq!(
            native_unsupported(&wrap, &routing).unwrap().0,
            "native_dataplane_unsupported"
        );
        let kvm = to_js(
            &json!({"id": "vm-1", "dataplane": "crag", "runtime_type": "kvm", "proxy": local}),
        );
        assert_eq!(
            native_unsupported(&kvm, &routing).unwrap().0,
            "native_kvm_unsupported"
        );
        // The exit is checked against the payload at start (`native_upstream`).
        let socks = to_js(&json!({"id": "vm-1", "dataplane": "crag", "proxy": {"id": "px-1"}}));
        assert_eq!(native_unsupported(&socks, &routing), None);
    }
}
