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
}

impl Default for LabState {
    fn default() -> Self {
        LabState {
            mode: "passive".to_string(),
            chaos: Chaos::default(),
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

    fn run(&self, args: &[String]) -> Result<(), String> {
        match self {
            Backend::Simulated => Ok(()),
            Backend::Disabled => Err("control is disabled; start paketod with --control".into()),
            Backend::LabCtl(path) => {
                let output = Command::new(path)
                    .args(args)
                    .output()
                    .map_err(|e| format!("cannot run {path}: {e}"))?;
                if output.status.success() {
                    Ok(())
                } else {
                    Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
                }
            }
        }
    }

    pub fn set_chaos(&self, lab: &SharedLab, chaos: Chaos) -> Result<(), String> {
        if chaos.delay > 5000 || chaos.jitter > 2000 || chaos.loss > 100 {
            return Err("delay ≤ 5000 ms, jitter ≤ 2000 ms, loss ≤ 100 %".into());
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

    pub fn clear_chaos(&self, lab: &SharedLab) -> Result<(), String> {
        self.run(&["chaos-off".into()])?;
        lab.lock().unwrap().chaos = Chaos::default();
        Ok(())
    }

    pub fn set_mode(&self, lab: &SharedLab, mode: &str, confirmed: bool) -> Result<(), String> {
        if !matches!(mode, "passive" | "mitm" | "stop") {
            return Err("mode must be passive, mitm or stop".into());
        }
        if mode == "mitm" && !confirmed {
            return Err("mitm requires confirm: true (own devices in the lab network only)".into());
        }
        self.run(&[mode.to_string()])?;
        let mut state = lab.lock().unwrap();
        state.mode = mode.to_string();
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
}
