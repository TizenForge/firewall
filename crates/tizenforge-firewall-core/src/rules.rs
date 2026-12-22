//! The rules for `iptables-restore`. The kernel of the TV has no `conntrack`, `owner`, `limit` and `multiport` match.
use crate::attempts::{self, Counts, SLOTS};
use crate::group::{CLASS, SHARED_CLASS};

pub const CHAIN: &str = "TF_FIREWALL";

/// The ports of sshd and sdbd.
pub const REPAIR_PORTS: [u16; 2] = [22, 26101];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub const ALL: [Family; 2] = [Family::V4, Family::V6];

    pub fn restore(self) -> &'static str {
        match self {
            Family::V4 => "/usr/sbin/iptables-restore",
            Family::V6 => "/usr/sbin/ip6tables-restore",
        }
    }

    pub fn program(self) -> &'static str {
        match self {
            Family::V4 => "/usr/sbin/iptables",
            Family::V6 => "/usr/sbin/ip6tables",
        }
    }
}

/// The input for `iptables-restore --noflush`. The kernel changes the table in one step, so no packet goes past the chain.
/// The jump must be the first rule of OUTPUT, because a chain of Samsung can accept a packet. `jumps` is the number of the old jumps.
pub fn install(family: Family, reject: bool, jumps: usize) -> String {
    let drop = format!("-D OUTPUT -j {CHAIN}\n").repeat(jumps);
    format!("*filter\n{}{drop}-I OUTPUT 1 -j {CHAIN}\nCOMMIT\n", chain(family, reject))
}

/// The input that removes the chain and its jumps.
pub fn remove(jumps: usize) -> String {
    let drop = format!("-D OUTPUT -j {CHAIN}\n").repeat(jumps);
    format!("*filter\n:{CHAIN} - [0:0]\n{drop}-X {CHAIN}\nCOMMIT\n")
}

fn chain(family: Family, reject: bool) -> String {
    let mut text = format!(":{CHAIN} - [0:0]\n");
    let mut pass = |rule: &str| text += &format!("-A {CHAIN} {rule} -j RETURN\n");
    pass("-o lo");
    pass(&format!("-m cgroup --cgroup {CLASS}"));
    // Without these answers, nobody can repair the TV from the network.
    for port in REPAIR_PORTS {
        pass(&format!("-p tcp -m tcp --sport {port}"));
    }
    // The kernel answers a SYN before a full socket exists, so the cgroup match does not see the group of the server.
    pass("-p tcp -m tcp --tcp-flags SYN,ACK SYN,ACK");
    // The old sockets of a shared process have this class, and only the answers of servers pass. The ports of outgoing
    // connections start at 32768.
    for protocol in ["udp", "tcp"] {
        pass(&format!("-p {protocol} -m {protocol} --sport 0:32767 -m cgroup --cgroup {SHARED_CLASS}"));
    }
    match family {
        Family::V4 => {
            pass("-p udp -m udp --sport 68 --dport 67");
            // The answer to a ping.
            pass("-p icmp -m icmp --icmp-type 0");
        }
        Family::V6 => {
            pass("-p udp -m udp --sport 546 --dport 547");
            // The answer to a ping, router and neighbour discovery, and the multicast report that switches need for it.
            for kind in [129, 133, 135, 136, 143] {
                pass(&format!("-p ipv6-icmp -m icmp6 --icmpv6-type {kind}"));
            }
        }
    }
    if reject {
        // The reset ends an old connection at once, so its app connects again with its own class.
        text += &format!("-A {CHAIN} -p tcp -m tcp -m cgroup --cgroup {SHARED_CLASS} -j REJECT --reject-with tcp-reset\n");
        for slot in 0..SLOTS {
            text += &format!("-A {CHAIN} -m cgroup --cgroup {} -j REJECT\n", attempts::class(slot));
        }
    }
    text += &format!("-A {CHAIN}{}\n", if reject { " -j REJECT" } else { "" });
    text
}

/// The positions of the jumps to the chain in the output of `iptables -S`. The first rule has the position 1.
pub fn jumps(listing: &str) -> Vec<usize> {
    let jump = format!("-A OUTPUT -j {CHAIN}");
    listing.lines().filter(|line| line.starts_with("-A OUTPUT")).enumerate().filter(|(_, line)| *line == jump).map(|(i, _)| i + 1).collect()
}

/// The chain in the output of `iptables -S`, or `None` if it does not exist.
pub fn select(listing: &str) -> Option<String> {
    let chain = format!("-N {CHAIN}");
    let rule = format!("-A {CHAIN}");
    listing.lines().any(|line| line == chain).then(|| {
        let own = |line: &&str| line.strip_prefix(rule.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with(' '));
        listing.lines().filter(own).map(|line| format!("{line}\n")).collect()
    })
}

/// The rules of the chain in the output of `iptables -S <chain>`, to find a change by another program.
pub fn intact(family: Family, reject: bool, listing: &str) -> bool {
    let rules = listing.lines().filter(|line| line.starts_with("-A ")).count();
    let last = listing.lines().last().unwrap_or_default();
    rules == chain(family, reject).lines().filter(|line| line.starts_with("-A ")).count() && last.contains("-j REJECT") == reject
}

fn packets(line: &str) -> Option<u64> {
    line.split_whitespace().next()?.parse().ok()
}

/// The rejected packets in the output of `iptables -nvxL <chain>`. Without a REJECT rule, these are the packets of the last rule.
pub fn stopped(listing: &str) -> Option<u64> {
    let last = packets(listing.lines().rfind(|line| !line.trim().is_empty())?)?;
    let rejects: Vec<u64> = listing.lines().filter(|line| line.contains(" REJECT ")).filter_map(packets).collect();
    Some(if rejects.is_empty() { last } else { rejects.iter().sum() })
}

/// Adds the packets of the waiting packages in the output of `iptables -nvxL <chain>`. `None` if a counter is missing.
pub fn attempts(listing: &str, counts: &mut Counts) -> Option<()> {
    for (slot, count) in counts.iter_mut().enumerate() {
        let class = attempts::class(slot).to_string();
        let rule = listing.lines().find(|line| {
            let mut words = line.split_whitespace().skip_while(|word| *word != "cgroup");
            words.nth(1) == Some(class.as_str())
        })?;
        *count += packets(rule)?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_mode_on_rejects() {
        for family in Family::ALL {
            assert!(chain(family, true).ends_with("-A TF_FIREWALL -j REJECT\n"));
            assert!(!chain(family, false).contains("REJECT"));
            assert!(intact(family, true, &chain(family, true)));
            assert!(!intact(family, true, &chain(family, false)));
        }
    }

    #[test]
    fn a_server_can_accept_a_connection() {
        for family in Family::ALL {
            assert!(chain(family, true).contains("-A TF_FIREWALL -p tcp -m tcp --tcp-flags SYN,ACK SYN,ACK -j RETURN\n"));
        }
    }

    #[test]
    fn the_tv_answers_a_ping_and_sends_none() {
        let v4 = chain(Family::V4, true);
        assert!(v4.contains("-A TF_FIREWALL -p icmp -m icmp --icmp-type 0 -j RETURN\n"));
        assert_eq!(v4.matches("-p icmp").count(), 1);
        let v6 = chain(Family::V6, true);
        assert!(v6.contains("--icmpv6-type 129 -j RETURN\n"));
        assert!(!v6.contains("--icmpv6-type 128"));
    }

    #[test]
    fn an_old_connection_of_a_shared_process_ends() {
        for family in Family::ALL {
            let rules = chain(family, true);
            let servers = rules.find(&format!("-p tcp -m tcp --sport 0:32767 -m cgroup --cgroup {SHARED_CLASS} -j RETURN")).unwrap();
            let reset = rules.find(&format!("-p tcp -m tcp -m cgroup --cgroup {SHARED_CLASS} -j REJECT --reject-with tcp-reset")).unwrap();
            assert!(servers < reset);
            assert!(!rules.contains("--dport 53"), "the names of all web services");
        }
    }

    #[test]
    fn the_jump_is_the_last_change() {
        assert!(
            install(Family::V4, true, 2)
                .ends_with("-j REJECT\n-D OUTPUT -j TF_FIREWALL\n-D OUTPUT -j TF_FIREWALL\n-I OUTPUT 1 -j TF_FIREWALL\nCOMMIT\n")
        );
        assert_eq!(remove(1), "*filter\n:TF_FIREWALL - [0:0]\n-D OUTPUT -j TF_FIREWALL\n-X TF_FIREWALL\nCOMMIT\n");
    }

    #[test]
    fn positions_and_counters() {
        let listing = "-P OUTPUT ACCEPT\n-A OUTPUT -j STC_OUT\n-A OUTPUT -j TF_FIREWALL\n-A OUTPUT -j TF_FIREWALL\n";
        assert_eq!(jumps(listing), [2, 3]);
        assert_eq!(select(listing), None);
        assert_eq!(select("-N TF_FIREWALL\n-N STC\n-A STC -j X\n-A TF_FIREWALL\n").as_deref(), Some("-A TF_FIREWALL\n"));
        let counters = "Chain X (1 references)\n pkts bytes target\n  5 300 RETURN all\n  12 900 REJECT all\n";
        assert_eq!(stopped(counters), Some(12));
        assert_eq!(stopped("Chain X (1 references)\n"), None);
        assert_eq!(stopped("  5 300 REJECT all\n  12 900 REJECT all\n"), Some(17));
    }

    #[test]
    fn each_waiting_package_has_a_counter() {
        let mut listing = String::from("  9 1 RETURN all -- * * 0.0.0.0/0 0.0.0.0/0 cgroup 15794177\n");
        for slot in 0..SLOTS {
            let class = attempts::class(slot);
            assert!(chain(Family::V4, true).contains(&format!("--cgroup {class} -j REJECT\n")));
            assert!(!chain(Family::V4, false).contains(&format!("--cgroup {class} ")));
            listing += &format!("  {slot} 1 REJECT all -- * * 0.0.0.0/0 0.0.0.0/0 cgroup {class} reject-with icmp-port-unreachable\n");
        }
        let mut counts = [1; SLOTS];
        assert_eq!(attempts(&listing, &mut counts), Some(()));
        assert_eq!(counts, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(attempts("  12 900 REJECT all\n", &mut counts), None);
    }
}
