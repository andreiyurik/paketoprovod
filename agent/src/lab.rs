use serde::{Deserialize, Serialize};
use std::process::Command;
use std::sync::{Arc, Mutex};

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
    pub proxy: String,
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
    for line in text.lines() {
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let number = |value: &str| value.parse::<u32>().map_err(|_| format!("bad number in {line}"));
        match key {
            "mode" => mode = Some(value.to_string()),
            "proxy" => proxy = value.to_string(),
            "netem" => netem = Some(value.to_string()),
            "delay" => chaos.delay = number(value)?,
            "jitter" => chaos.jitter = number(value)?,
            "loss" => chaos.loss = number(value)?,
            _ => {}
        }
    }
    let mode = mode.ok_or("state has no mode")?;
    if !matches!(mode.as_str(), "passive" | "mitm") {
        return Err(format!("unknown mode {mode}"));
    }
    match netem.as_deref() {
        Some("none") => chaos = Chaos::default(),
        Some("active") => {}
        Some(other) => return Err(format!("netem state is {other}")),
        None => return Err("state has no netem".into()),
    }
    Ok(LabState { mode, chaos, proxy })
}

impl Default for LabState {
    fn default() -> Self {
        LabState {
            mode: "passive".to_string(),
            chaos: Chaos::default(),
            proxy: "none".to_string(),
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

impl Backend {
    pub fn is_simulated(&self) -> bool {
        matches!(self, Backend::Simulated)
    }

    pub fn is_enabled(&self) -> bool {
        !matches!(self, Backend::Disabled)
    }

    fn run_output(&self, args: &[String]) -> Result<String, LabError> {
        match self {
            Backend::Simulated => Ok(String::new()),
            Backend::Disabled => Err(LabError::Invalid(
                "control is disabled; start paketod with --control".into(),
            )),
            Backend::LabCtl(path) => {
                let output = Command::new(path)
                    .args(args)
                    .output()
                    .map_err(|e| LabError::Failed(format!("cannot run {path}: {e}")))?;
                if output.status.success() {
                    return Ok(String::from_utf8_lossy(&output.stdout).to_string());
                }
                let stderr = String::from_utf8_lossy(&output.stderr);
                let reason = stderr.trim().lines().last().unwrap_or("").to_string();
                Err(LabError::Failed(if reason.is_empty() {
                    format!("lab-ctl {} failed ({})", args.join(" "), output.status)
                } else {
                    reason
                }))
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

    pub fn adopt_state(&self, lab: &SharedLab) -> Result<(), String> {
        if !matches!(self, Backend::LabCtl(_)) {
            return Ok(());
        }
        let adopted = match self.read_state() {
            Ok(state) => state,
            Err(reason) => {
                eprintln!("lab state unreadable ({reason}); resetting the lab");
                self.run(&["stop".into()]).map_err(|e| e.message().to_string())?;
                LabState::default()
            }
        };
        *lab.lock().unwrap() = adopted;
        Ok(())
    }

    pub fn refresh_health(&self, lab: &SharedLab) {
        if !matches!(self, Backend::LabCtl(_)) {
            return;
        }
        if lab.lock().unwrap().mode != "mitm" {
            return;
        }
        if let Ok(real) = self.read_state() {
            let mut state = lab.lock().unwrap();
            state.mode = real.mode;
            state.proxy = real.proxy;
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
        lab.lock().unwrap().chaos = chaos;
        Ok(())
    }

    pub fn clear_chaos(&self, lab: &SharedLab) -> Result<(), LabError> {
        self.run(&["chaos-off".into()])?;
        lab.lock().unwrap().chaos = Chaos::default();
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
        if let Err(err) = self.run(&[mode.to_string()]) {
            if let Ok(real) = self.read_state() {
                let mut state = lab.lock().unwrap();
                state.mode = real.mode;
                state.proxy = real.proxy;
            }
            return Err(err);
        }
        let mut state = lab.lock().unwrap();
        state.mode = mode.to_string();
        state.proxy = if mode == "mitm" { "ok" } else { "none" }.to_string();
        if mode == "stop" {
            state.chaos = Chaos::default();
        }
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
        backend.adopt_state(&lab).unwrap();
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
        backend.adopt_state(&lab).unwrap();
        assert_eq!(lab.lock().unwrap().chaos, Chaos::default());
        let Backend::LabCtl(path) = &backend else { unreachable!() };
        assert!(std::path::Path::new(&format!("{path}.log")).exists());
    }

    #[test]
    fn req_lab_010_unparsed_netem_is_never_reported_clean() {
        assert!(parse_state("mode=passive\nproxy=none\nnetem=unparsed\n").is_err());
        assert!(parse_state("mode=passive\nproxy=none\n").is_err());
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
        assert!(parse_state("mode=passive\nnetem=active\ndelay=x\n").is_err());
        assert!(parse_state("mode=weird\nnetem=none\n").is_err());
    }
}
