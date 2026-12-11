use serde::{Deserialize, Serialize};
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
const HEALTH_TTL: Duration = Duration::from_secs(5);
const REASON_LIMIT: usize = 200;

static LAB_CTL_GATE: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Chaos {
    pub delay: u32,
    pub jitter: u32,
    pub loss: u32,
}

#[derive(Clone, Debug)]
pub struct LabState {
    pub mode: String,
    pub chaos: Chaos,
    pub chaos_unknown: bool,
    pub proxy: String,
    pub control_error: Option<String>,
    pub generation: u64,
    pub health_checked: Option<Instant>,
}

impl LabState {
    fn touch(&mut self) {
        self.generation += 1;
        self.health_checked = None;
    }

    fn adopt(&mut self, real: LabState) {
        self.mode = real.mode;
        self.chaos = real.chaos;
        self.chaos_unknown = real.chaos_unknown;
        self.proxy = real.proxy;
        self.touch();
    }
}

#[derive(Debug, PartialEq)]
pub enum LabError {
    Invalid(String),
    Failed(String),
}

impl LabError {
    pub fn message(&self) -> &str {
        match self {
            LabError::Invalid(message) | LabError::Failed(message) => message,
        }
    }

    pub fn is_failure(&self) -> bool {
        matches!(self, LabError::Failed(_))
    }
}

pub fn parse_state(text: &str) -> Result<LabState, String> {
    let mut mode = None;
    let mut proxy = "none".to_string();
    let mut netem = None;
    let mut chaos = Chaos::default();
    let mut numbers_ok = true;
    for line in text.lines() {
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let mut number = |target: &mut u32| match value.parse::<u32>() {
            Ok(parsed) => *target = parsed,
            Err(_) => numbers_ok = false,
        };
        match key {
            "mode" => mode = Some(value.to_string()),
            "proxy" => proxy = value.to_string(),
            "netem" => netem = Some(value.to_string()),
            "delay" => number(&mut chaos.delay),
            "jitter" => number(&mut chaos.jitter),
            "loss" => number(&mut chaos.loss),
            _ => {}
        }
    }
    let mode = mode.ok_or("state has no mode")?;
    if !matches!(mode.as_str(), "passive" | "mitm") {
        return Err(format!("unknown mode {mode}"));
    }
    let (chaos, chaos_unknown) = match netem.as_deref() {
        Some("none") => (Chaos::default(), false),
        Some("active") if numbers_ok => (chaos, false),
        _ => (Chaos::default(), true),
    };
    Ok(LabState {
        mode,
        chaos,
        chaos_unknown,
        proxy,
        ..LabState::default()
    })
}

impl Default for LabState {
    fn default() -> Self {
        LabState {
            mode: "passive".to_string(),
            chaos: Chaos::default(),
            chaos_unknown: false,
            proxy: "none".to_string(),
            control_error: None,
            generation: 0,
            health_checked: None,
        }
    }
}

pub type SharedLab = Arc<Mutex<LabState>>;

#[derive(Clone)]
pub enum Backend {
    Simulated,
    LabCtl(String),
    Disabled,
}

pub struct CommandOutput {
    pub success: bool,
    pub status: String,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_command(path: &str, args: &[String], timeout: Duration) -> Result<CommandOutput, String> {
    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {path}: {e}"))?;
    let mut stdout = child.stdout.take().ok_or("no stdout pipe")?;
    let mut stderr = child.stderr.take().ok_or("no stderr pipe")?;
    let out_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        bytes
    });
    let err_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.read_to_end(&mut bytes);
        bytes
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().map_err(|e| format!("cannot wait for {path}: {e}"))? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{path} timed out after {} s", timeout.as_secs().max(1)));
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    Ok(CommandOutput {
        success: status.success(),
        status: status.to_string(),
        stdout: String::from_utf8_lossy(&stdout).to_string(),
        stderr: String::from_utf8_lossy(&stderr).to_string(),
    })
}

pub fn failure_reason(stderr: &str) -> Option<String> {
    stderr
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.chars().all(|c| matches!(c, '^' | '~' | ' ' | '\t')))
        .map(|line| line.chars().take(REASON_LIMIT).collect())
}

impl Backend {
    pub fn is_simulated(&self) -> bool {
        matches!(self, Backend::Simulated)
    }

    pub fn is_enabled(&self) -> bool {
        !matches!(self, Backend::Disabled)
    }

    fn is_lab_ctl(&self) -> bool {
        matches!(self, Backend::LabCtl(_))
    }

    fn run_output(&self, args: &[String]) -> Result<String, LabError> {
        match self {
            Backend::Simulated => Ok(String::new()),
            Backend::Disabled => Err(LabError::Invalid(
                "control is disabled; start paketod with --control".into(),
            )),
            Backend::LabCtl(path) => {
                let _gate = LAB_CTL_GATE.lock().unwrap_or_else(|e| e.into_inner());
                let output = run_command(path, args, COMMAND_TIMEOUT).map_err(LabError::Failed)?;
                if output.success {
                    return Ok(output.stdout);
                }
                Err(LabError::Failed(failure_reason(&output.stderr).unwrap_or_else(|| {
                    format!("lab-ctl {} failed ({})", args.join(" "), output.status)
                })))
            }
        }
    }

    fn run(&self, args: &[String]) -> Result<(), LabError> {
        self.run_output(args).map(|_| ())
    }

    pub fn read_state(&self) -> Result<LabState, String> {
        let text = self
            .run_output(&["status".into(), "--kv".into()])
            .map_err(|e| e.message().to_string())?;
        parse_state(&text)
    }

    pub fn adopt_state(&self, lab: &SharedLab) {
        if !self.is_lab_ctl() {
            return;
        }
        match self.read_state() {
            Ok(real) => lab.lock().unwrap().adopt(real),
            Err(reason) => {
                eprintln!("lab state unreadable ({reason}); resetting the lab");
                match self.run(&["stop".into()]) {
                    Ok(()) => lab.lock().unwrap().adopt(LabState::default()),
                    Err(err) => {
                        let message = format!("lab-ctl unavailable: {}", err.message());
                        eprintln!("{message}");
                        lab.lock().unwrap().control_error = Some(message);
                    }
                }
            }
        }
    }

    pub fn refresh_health(&self, lab: &SharedLab) {
        if !self.is_lab_ctl() {
            return;
        }
        let generation = {
            let mut state = lab.lock().unwrap();
            if state.mode != "mitm" {
                return;
            }
            if state.health_checked.is_some_and(|at| at.elapsed() < HEALTH_TTL) {
                return;
            }
            state.health_checked = Some(Instant::now());
            state.generation
        };
        let result = self.read_state();
        let mut state = lab.lock().unwrap();
        if state.generation != generation {
            return;
        }
        state.health_checked = Some(Instant::now());
        match result {
            Ok(real) => {
                state.mode = real.mode;
                state.proxy = real.proxy;
            }
            Err(_) => state.proxy = "unknown".to_string(),
        }
    }

    pub fn set_chaos(&self, lab: &SharedLab, chaos: Chaos) -> Result<(), LabError> {
        if chaos.delay > 5000 || chaos.jitter > 2000 || chaos.loss > 100 {
            return Err(LabError::Invalid(
                "delay ≤ 5000 ms, jitter ≤ 2000 ms, loss ≤ 100 %".into(),
            ));
        }
        if chaos == Chaos::default() {
            return self.clear_chaos(lab);
        }
        self.run(&[
            "chaos".into(),
            chaos.delay.to_string(),
            chaos.jitter.to_string(),
            chaos.loss.to_string(),
        ])?;
        let mut state = lab.lock().unwrap();
        state.chaos = chaos;
        state.chaos_unknown = false;
        state.touch();
        Ok(())
    }

    pub fn clear_chaos(&self, lab: &SharedLab) -> Result<(), LabError> {
        self.run(&["chaos-off".into()])?;
        let mut state = lab.lock().unwrap();
        state.chaos = Chaos::default();
        state.chaos_unknown = false;
        state.touch();
        Ok(())
    }

    pub fn set_mode(&self, lab: &SharedLab, mode: &str, confirmed: bool) -> Result<(), LabError> {
        if !matches!(mode, "passive" | "mitm" | "stop") {
            return Err(LabError::Invalid("mode must be passive, mitm or stop".into()));
        }
        if mode == "mitm" && !confirmed {
            return Err(LabError::Invalid(
                "mitm requires confirm: true (own devices in the lab network only)".into(),
            ));
        }
        lab.lock().unwrap().touch();
        if let Err(err) = self.run(&[mode.to_string()]) {
            if self.is_lab_ctl() {
                if let Ok(real) = self.read_state() {
                    lab.lock().unwrap().adopt(real);
                }
            }
            return Err(err);
        }
        let mut state = lab.lock().unwrap();
        state.mode = mode.to_string();
        state.proxy = if mode == "mitm" { "ok" } else { "none" }.to_string();
        if mode == "stop" {
            state.chaos = Chaos::default();
            state.chaos_unknown = false;
        }
        state.touch();
        state.health_checked = Some(Instant::now());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab() -> SharedLab {
        Arc::new(Mutex::new(LabState::default()))
    }

    #[test]
    fn req_lab_001_simulated_backend_stores_chaos() {
        let lab = lab();
        let chaos = Chaos { delay: 120, jitter: 30, loss: 4 };
        Backend::Simulated.set_chaos(&lab, chaos).unwrap();
        assert_eq!(lab.lock().unwrap().chaos, chaos);
    }

    #[test]
    fn req_lab_002_out_of_range_chaos_is_rejected() {
        let lab = lab();
        let chaos = Chaos { delay: 10, jitter: 0, loss: 101 };
        assert!(Backend::Simulated.set_chaos(&lab, chaos).is_err());
        assert_eq!(lab.lock().unwrap().chaos, Chaos::default());
    }

    #[test]
    fn req_lab_003_unknown_mode_is_rejected() {
        assert!(Backend::Simulated.set_mode(&lab(), "rm -rf", false).is_err());
    }

    #[test]
    fn req_lab_004_disabled_backend_refuses_changes() {
        let lab = lab();
        let chaos = Chaos { delay: 10, jitter: 0, loss: 1 };
        assert!(Backend::Disabled.set_chaos(&lab, chaos).is_err());
        assert!(Backend::Disabled.set_mode(&lab, "mitm", true).is_err());
    }

    #[test]
    fn req_lab_005_stop_resets_chaos() {
        let lab = lab();
        Backend::Simulated
            .set_chaos(&lab, Chaos { delay: 50, jitter: 0, loss: 2 })
            .unwrap();
        Backend::Simulated.set_mode(&lab, "stop", false).unwrap();
        assert_eq!(lab.lock().unwrap().chaos, Chaos::default());
    }

    #[test]
    fn req_lab_006_mitm_requires_confirmation() {
        let lab = lab();
        assert!(Backend::Simulated.set_mode(&lab, "mitm", false).is_err());
        assert_eq!(lab.lock().unwrap().mode, "passive");
        Backend::Simulated.set_mode(&lab, "mitm", true).unwrap();
        assert_eq!(lab.lock().unwrap().mode, "mitm");
    }

    fn fake_lab_ctl(name: &str, script: &str) -> Backend {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("paketod-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lab-ctl");
        std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        Backend::LabCtl(path.to_string_lossy().to_string())
    }

    #[test]
    fn req_lab_007_mitm_refused_by_controller_keeps_passive_and_reports_reason() {
        let backend = fake_lab_ctl(
            "refuse",
            "case \"$1\" in mitm) echo 'proxy is not accepting connections' >&2; exit 1;; status) printf 'mode=passive\\nproxy=none\\nnetem=none\\n';; esac",
        );
        let lab = lab();
        let err = backend.set_mode(&lab, "mitm", true).unwrap_err();
        assert_eq!(err, LabError::Failed("proxy is not accepting connections".into()));
        assert!(err.is_failure());
        assert_eq!(lab.lock().unwrap().mode, "passive");
    }

    #[test]
    fn req_lab_008_startup_adopts_real_netem_state() {
        let backend = fake_lab_ctl(
            "adopt",
            "printf 'mode=passive\\nproxy=none\\nnetem=active\\ndelay=100\\njitter=10\\nloss=5\\n'",
        );
        let lab = lab();
        backend.adopt_state(&lab);
        let state = lab.lock().unwrap();
        assert_eq!(state.chaos, Chaos { delay: 100, jitter: 10, loss: 5 });
        assert_eq!(state.mode, "passive");
    }

    #[test]
    fn req_lab_009_unreadable_state_resets_the_lab() {
        let backend = fake_lab_ctl(
            "reset",
            "case \"$1\" in stop) echo stopped >> \"$0.log\";; *) echo garbage;; esac",
        );
        let lab = lab();
        lab.lock().unwrap().chaos = Chaos { delay: 1, jitter: 1, loss: 1 };
        backend.adopt_state(&lab);
        assert_eq!(lab.lock().unwrap().chaos, Chaos::default());
        let Backend::LabCtl(path) = &backend else { unreachable!() };
        assert!(std::path::Path::new(&format!("{path}.log")).exists());
    }

    #[test]
    fn req_lab_010_unparsed_netem_adopts_mode_and_marks_chaos_unknown() {
        let state = parse_state("mode=mitm\nproxy=ok\nnetem=unparsed\n").unwrap();
        assert_eq!(state.mode, "mitm");
        assert!(state.chaos_unknown);
        assert!(parse_state("mode=passive\nproxy=none\n").unwrap().chaos_unknown);
        assert!(parse_state("proxy=none\nnetem=none\n").is_err());
    }

    #[test]
    fn req_lab_017_unparsed_netem_at_startup_does_not_reset_the_lab() {
        let backend = fake_lab_ctl(
            "noreset",
            "case \"$1\" in stop) echo stopped >> \"$0.log\";; *) printf 'mode=mitm\\nproxy=ok\\nnetem=unparsed\\n';; esac",
        );
        let lab = lab();
        backend.adopt_state(&lab);
        let state = lab.lock().unwrap();
        assert_eq!(state.mode, "mitm");
        assert!(state.chaos_unknown);
        let Backend::LabCtl(path) = &backend else { unreachable!() };
        assert!(!std::path::Path::new(&format!("{path}.log")).exists());
    }

    #[test]
    fn req_lab_018_missing_lab_ctl_marks_control_unavailable() {
        let backend = Backend::LabCtl("/nonexistent/lab-ctl".into());
        let lab = lab();
        backend.adopt_state(&lab);
        assert!(lab.lock().unwrap().control_error.is_some());
    }

    #[test]
    fn req_lab_019_command_timeout_kills_the_child() {
        let started = Instant::now();
        let err = run_command("/bin/sleep", &["30".into()], Duration::from_millis(200)).err().unwrap();
        assert!(err.contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn req_lab_020_failure_reason_skips_caret_lines_and_is_limited() {
        let stderr = "\n  \nError: Could not process rule\nnft add rule x\n   ^^^^\n";
        assert_eq!(failure_reason(stderr).unwrap(), "Error: Could not process rule");
        assert_eq!(failure_reason("   ^~~\n"), None);
        assert_eq!(failure_reason(&"x".repeat(500)).unwrap().len(), REASON_LIMIT);
    }

    #[test]
    fn req_lab_021_health_is_cached_and_failed_status_reads_unknown() {
        let backend = fake_lab_ctl(
            "cache",
            "echo x >> \"$0.count\"; case \"$1\" in status) exit 1;; esac",
        );
        let lab = lab();
        lab.lock().unwrap().mode = "mitm".into();
        lab.lock().unwrap().proxy = "ok".into();
        backend.refresh_health(&lab);
        backend.refresh_health(&lab);
        assert_eq!(lab.lock().unwrap().proxy, "unknown");
        let Backend::LabCtl(path) = &backend else { unreachable!() };
        let calls = std::fs::read_to_string(format!("{path}.count")).unwrap();
        assert_eq!(calls.lines().count(), 1);
    }

    #[test]
    fn req_lab_022_stale_health_read_does_not_overwrite_newer_mode() {
        let backend = fake_lab_ctl("stale", "sleep 1; printf 'mode=mitm\\nproxy=down\\nnetem=none\\n'");
        let lab = lab();
        lab.lock().unwrap().mode = "mitm".into();
        lab.lock().unwrap().proxy = "ok".into();
        let reader = {
            let (backend, lab) = (backend.clone(), lab.clone());
            std::thread::spawn(move || backend.refresh_health(&lab))
        };
        std::thread::sleep(Duration::from_millis(300));
        {
            let mut state = lab.lock().unwrap();
            state.mode = "passive".into();
            state.proxy = "none".into();
            state.generation += 1;
        }
        reader.join().unwrap();
        let state = lab.lock().unwrap();
        assert_eq!(state.mode, "passive");
        assert_eq!(state.proxy, "none");
    }

    #[test]
    fn req_lab_011_parse_state_reads_mitm_and_proxy_health() {
        let state = parse_state("mode=mitm\nproxy=down\nnetem=none\n").unwrap();
        assert_eq!(state.mode, "mitm");
        assert_eq!(state.proxy, "down");
        assert_eq!(state.chaos, Chaos::default());
    }

    #[test]
    fn req_lab_012_degraded_proxy_is_reflected_after_refresh() {
        let backend = fake_lab_ctl("degraded", "printf 'mode=mitm\\nproxy=down\\nnetem=none\\n'");
        let lab = lab();
        lab.lock().unwrap().mode = "mitm".into();
        lab.lock().unwrap().proxy = "ok".into();
        backend.refresh_health(&lab);
        assert_eq!(lab.lock().unwrap().proxy, "down");
    }

    #[test]
    fn req_lab_013_parse_state_rejects_bad_numbers_and_modes() {
        assert!(parse_state("mode=passive\nnetem=active\ndelay=x\n").unwrap().chaos_unknown);
        assert!(parse_state("mode=weird\nnetem=none\n").is_err());
    }
}
