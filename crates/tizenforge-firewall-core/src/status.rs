//! What the root service reports to the UI.
use std::collections::BTreeSet;

pub const FILE: &str = "firewall.status";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// `off`, `log` or `on`: the rules that the kernel has now.
    pub active: String,
    /// The packets that the last rule counted or rejected.
    pub stopped: u64,
    /// The seconds since the start of the TV at the last write.
    pub uptime: u64,
    pub error: String,
    /// The packages and programs without access that had a connection.
    pub seen: BTreeSet<String>,
}

impl Status {
    pub fn text(&self) -> String {
        let mut text =
            format!("active {}\nstopped {}\nuptime {}\nerror {}\n", self.active, self.stopped, self.uptime, self.error.replace('\n', " "));
        for name in &self.seen {
            text += &format!("seen {name}\n");
        }
        text
    }

    pub fn parse(text: &str) -> Status {
        let mut status = Status::default();
        for (key, value) in text.lines().filter_map(|line| line.split_once(' ')) {
            match key {
                "active" => status.active = value.into(),
                "stopped" => status.stopped = value.parse().unwrap_or(0),
                "uptime" => status.uptime = value.parse().unwrap_or(0),
                "error" => status.error = value.into(),
                "seen" => _ = status.seen.insert(value.into()),
                _ => {}
            }
        }
        status
    }
}

pub fn uptime() -> u64 {
    let text = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
    text.split('.').next().and_then(|seconds| seconds.parse().ok()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_round_trips() {
        let status = Status {
            active: "log".into(),
            stopped: 4,
            uptime: 90,
            error: "no file".into(),
            seen: BTreeSet::from(["/usr/bin/muse-server".into(), "org.example.app".into()]),
        };
        assert_eq!(Status::parse(&status.text()), status);
    }
}
