//! Rootless `systemd --user` service unit generation/installation (`Delegate=yes`) and
//! ready-to-paste `taut_mcp` client configuration rendering.
//!
//! Enables automatic delegated cgroup v2 (`cpu`, `memory`, `pids`, `cgroup.freeze`),
//! session resume (`--session`), snapshots (`--snapshots`), Kaizen journaling (`--log`),
//! and native `systemctl --user reload` hot-reconciliation without root privileges.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::json::escape_json_str;

#[derive(Debug, Clone)]
pub struct SystemdUnitConfig {
    pub service_name: String,
    pub taut_bin: PathBuf,
    pub canvas_path: PathBuf,
    pub sock_path: Option<PathBuf>,
    pub state_root: PathBuf,
    pub working_dir: PathBuf,
    pub max_pinned: Option<usize>,
}

impl SystemdUnitConfig {
    /// Validate unit name (`[A-Za-z0-9_-]`) to prevent path traversal or malformed unit filenames.
    pub fn validate(&self) -> io::Result<()> {
        if self.service_name.is_empty()
            || !self
                .service_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid service name '{}' (expected ASCII alphanumeric, '-', or '_')",
                    self.service_name
                ),
            ));
        }
        Ok(())
    }

    /// Render a rootless `systemd --user` unit file with `Delegate=yes` for cgroup v2 delegation.
    pub fn render_unit(&self) -> io::Result<String> {
        self.validate()?;

        let sock_spec = match &self.sock_path {
            Some(p) => quote_systemd_arg(&p.display().to_string()),
            None => format!("%t/{}.sock", self.service_name),
        };
        let taut_bin = quote_systemd_arg(&self.taut_bin.display().to_string());
        let canvas = quote_systemd_arg(&self.canvas_path.display().to_string());
        let log_path = quote_systemd_arg(&self.state_root.join("kaizen.log").display().to_string());
        let snap_dir = quote_systemd_arg(&self.state_root.join("snapshots").display().to_string());
        let session_file =
            quote_systemd_arg(&self.state_root.join("session.card").display().to_string());
        let work_dir = quote_systemd_arg(&self.working_dir.display().to_string());

        let mut exec_start = format!(
            "{taut_bin} daemon {canvas} --sock {sock_spec} --log {log_path} --snapshots {snap_dir} --session {session_file}"
        );
        if let Some(wip) = self.max_pinned {
            exec_start.push_str(&format!(" --max-pinned {wip}"));
        }
        let exec_reload = format!("{taut_bin} reload {canvas} --sock {sock_spec}");

        let canvas_label = self
            .canvas_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("canvas");

        Ok(format!(
            "\
[Unit]
Description=Taut Rootless Canvas Supervisor ({canvas_label})
After=default.target

[Service]
Type=simple
Delegate=yes
WorkingDirectory={work_dir}
ExecStart={exec_start}
ExecReload={exec_reload}
KillSignal=SIGTERM
TimeoutStopSec=10
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
"
        ))
    }

    /// Atomically install `<unit_dir>/<service_name>.service` and ensure `state_root` exists.
    pub fn install_unit(&self, unit_dir: &Path) -> io::Result<PathBuf> {
        let content = self.render_unit()?;
        fs::create_dir_all(unit_dir)?;
        fs::create_dir_all(&self.state_root)?;

        let unit_path = unit_dir.join(format!("{}.service", self.service_name));
        let tmp_path = unit_dir.join(format!(".{}.service.tmp-{}", self.service_name, std::process::id()));
        fs::write(&tmp_path, content)?;
        fs::rename(&tmp_path, &unit_path)?;
        Ok(unit_path)
    }
}

/// Remove `<unit_dir>/<service_name>.service` cleanly. Returns `Ok(true)` if removed, `Ok(false)` if absent.
pub fn uninstall_unit(unit_dir: &Path, service_name: &str) -> io::Result<bool> {
    if service_name.is_empty()
        || !service_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid service name '{service_name}'"),
        ));
    }
    let unit_path = unit_dir.join(format!("{service_name}.service"));
    match fs::remove_file(&unit_path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Default rootless systemd user unit directory (`$XDG_CONFIG_HOME/systemd/user` or `~/.config/systemd/user`).
pub fn default_user_unit_dir() -> io::Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg).join("systemd").join("user"));
    }
    let home = std::env::var("HOME").map_err(|_| {
        io::Error::new(io::ErrorKind::NotFound, "HOME environment variable not set")
    })?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("systemd")
        .join("user"))
}

/// Default rootless state root (`$XDG_STATE_HOME/taut` or `~/.local/state/taut`).
pub fn default_state_root(service_name: &str) -> io::Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg).join(service_name));
    }
    let home = std::env::var("HOME").map_err(|_| {
        io::Error::new(io::ErrorKind::NotFound, "HOME environment variable not set")
    })?;
    Ok(PathBuf::from(home)
        .join(".local")
        .join("state")
        .join(service_name))
}

/// Render a valid JSON snippet for configuring `taut_mcp` in MCP-compatible AI clients.
pub fn render_mcp_config_json(taut_mcp_bin: &Path, sock_path: &Path) -> String {
    render_mcp_config_json_named("taut", taut_mcp_bin, sock_path)
}

/// Render a valid JSON snippet for configuring a named `taut_mcp` server instance.
pub fn render_mcp_config_json_named(
    server_name: &str,
    taut_mcp_bin: &Path,
    sock_path: &Path,
) -> String {
    let name_json = escape_json_str(server_name);
    let bin_json = escape_json_str(&taut_mcp_bin.display().to_string());
    let sock_json = escape_json_str(&sock_path.display().to_string());
    format!(
        "{{\n  \"mcpServers\": {{\n    {name_json}: {{\n      \"command\": {bin_json},\n      \"args\": [\"--sock\", {sock_json}]\n    }}\n  }}\n}}"
    )
}

fn quote_systemd_arg(s: &str) -> String {
    if s.chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\\')
    {
        let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    #[test]
    fn renders_and_installs_delegated_systemd_unit_and_mcp_json() {
        let tmp = std::env::temp_dir().join(format!("taut-systemd-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let unit_dir = tmp.join("systemd-user");
        let state_root = tmp.join("state");

        let cfg = SystemdUnitConfig {
            service_name: "taut-dev".to_string(),
            taut_bin: PathBuf::from("/usr/local/bin/taut"),
            canvas_path: PathBuf::from("/home/user/my workspace/dev.canvas"),
            sock_path: None,
            state_root: state_root.clone(),
            working_dir: PathBuf::from("/home/user/my workspace"),
            max_pinned: Some(2),
        };

        let unit = cfg.render_unit().expect("render unit");
        assert!(unit.contains("Delegate=yes"), "{unit}");
        assert!(unit.contains("KillSignal=SIGTERM"), "{unit}");
        assert!(unit.contains("--sock %t/taut-dev.sock"), "{unit}");
        assert!(unit.contains("--session "), "{unit}");
        assert!(unit.contains("--snapshots "), "{unit}");
        assert!(unit.contains("--log "), "{unit}");
        assert!(unit.contains("--max-pinned 2"), "{unit}");
        assert!(
            unit.contains("\"/home/user/my workspace/dev.canvas\""),
            "paths with spaces must be quoted:\n{unit}"
        );

        let installed = cfg.install_unit(&unit_dir).expect("install");
        assert!(installed.is_file());
        assert!(state_root.is_dir());
        assert!(uninstall_unit(&unit_dir, "taut-dev").expect("uninstall"));
        assert!(!installed.exists());
        assert!(!uninstall_unit(&unit_dir, "taut-dev").expect("idempotent uninstall"));

        let mcp_json = render_mcp_config_json(
            Path::new("/usr/local/bin/taut_mcp"),
            Path::new("/run/user/1000/taut.sock"),
        );
        let parsed = json::parse(&mcp_json).expect("valid mcp config json");
        assert_eq!(
            parsed
                .get("mcpServers")
                .and_then(|s| s.get("taut"))
                .and_then(|t| t.get("command"))
                .and_then(|c| c.as_str()),
            Some("/usr/local/bin/taut_mcp")
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
