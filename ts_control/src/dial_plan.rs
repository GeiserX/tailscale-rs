use core::{net::IpAddr, time::Duration};

use ts_control_serde::{ControlDialPlan, ControlIpCandidate};

/// A plan to connect to the control plane, supplied as part of a netmap update.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DialPlan {
    /// Use system DNS to resolve the control plane's IP address.
    #[default]
    UseDns,

    /// Use the contained plan to connect to the control plane.
    Plan(Vec<DialCandidate>),
}

/// A candidate endpoint for a control plane connection.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DialCandidate {
    // NOTE(npry): field order in this struct is load-bearing for the PartialOrd derive.
    // The relevant initial tuple is (priority, start_delay_sec).
    /// The priority of this candidate.
    ///
    /// Higher priorities are preferred over lower ones.
    pub priority: usize,

    /// How long to delay before attempting to use this candidate.
    pub start_delay_sec: Duration,
    /// Timeout before giving up on this candidate.
    pub timeout: Duration,

    /// The mode with which to connect.
    pub mode: DialMode,
}

/// The mode with which to connect to the control plane.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum DialMode {
    /// Connect directly via the indicated IP address (do not resolve using DNS).
    Ip(IpAddr),

    /// Resolve the control server's hostname with system DNS, but still on this candidate's
    /// start delay and timeout.
    ///
    /// Control sends this as a candidate with neither `IP` nor `ACEHost`. Go dials it through
    /// `dialHostOpt` with no address, which resolves the hostname (Go v1.106.0
    /// `control/controlhttp/client.go:131`, `tryURLUpgrade` at `client.go:410-418`).
    Dns,

    /// Connect to control over HTTPS using the proxy CONNECT method via the selected host.
    Ace {
        /// The hostname to connect to.
        ///
        /// This is always set as the HTTP request's `Host`.
        host: String,

        /// If present, the resolved address of the host to connect to.
        ip: Option<IpAddr>,
    },
}

impl From<ControlDialPlan<'_>> for DialPlan {
    fn from(value: ControlDialPlan<'_>) -> Self {
        (&value).into()
    }
}

impl TryFrom<ControlIpCandidate<'_>> for DialCandidate {
    type Error = ();

    fn try_from(value: ControlIpCandidate<'_>) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl From<&ControlDialPlan<'_>> for DialPlan {
    /// Only an empty candidate list means "use DNS": Go races every candidate it is given and
    /// falls back to DNS only when the list is empty or every candidate failed (Go v1.106.0
    /// `control/controlhttp/client.go:106,161-164`).
    fn from(value: &ControlDialPlan<'_>) -> Self {
        let mut plan_candidates = value
            .candidates
            .iter()
            .filter_map(|x| x.try_into().ok())
            .collect::<Vec<DialCandidate>>();

        // sort in decreasing priority order
        plan_candidates.sort_by(|a, b| a.cmp(b).reverse());

        if plan_candidates.is_empty() {
            DialPlan::UseDns
        } else {
            DialPlan::Plan(plan_candidates)
        }
    }
}

impl TryFrom<&ControlIpCandidate<'_>> for DialCandidate {
    type Error = ();

    /// Every candidate converts: one with neither IP nor ACE host is a [`DialMode::Dns`]
    /// candidate. The error type is kept for API compatibility.
    fn try_from(value: &ControlIpCandidate<'_>) -> Result<Self, Self::Error> {
        // Go tests `cand.ACEHost != ""` (`control/controlhttp/client.go:123`, `tryURLUpgrade` at
        // `client.go:427`), so an empty ACE host is no ACE host.
        let mode = match (
            value.ace_host.as_deref().filter(|h| !h.is_empty()),
            value.ip,
        ) {
            (Some(ace_host), ip) => DialMode::Ace {
                host: ace_host.to_string(),
                ip,
            },
            (None, Some(ip)) => DialMode::Ip(ip),
            (None, None) => DialMode::Dns,
        };

        Ok(Self {
            mode,
            timeout: value.dial_timeout_sec,
            start_delay_sec: value.dial_start_delay_sec,
            priority: value.priority.clamp(0, 256) as _,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(json: &str) -> DialPlan {
        DialPlan::from(serde_json::from_str::<ControlDialPlan>(json).unwrap())
    }

    fn modes(plan: &DialPlan) -> Vec<DialMode> {
        match plan {
            DialPlan::UseDns => panic!("expected a plan, got UseDns"),
            DialPlan::Plan(c) => c.iter().map(|c| c.mode.clone()).collect(),
        }
    }

    const IP: IpAddr = IpAddr::V4(core::net::Ipv4Addr::new(192, 0, 2, 1));

    // Go dials a candidate with neither IP nor ACEHost by DNS (`client.go:131`) and counts it
    // towards "all candidates failed" (`client.go:161`).
    #[test]
    fn candidate_without_ip_or_ace_dials_dns() {
        let p = plan(
            r#"{"Candidates":[
                {"IP":"192.0.2.1","DialTimeoutSec":5,"Priority":2},
                {"DialStartDelaySec":1,"DialTimeoutSec":5,"Priority":1}]}"#,
        );
        assert_eq!(modes(&p), [DialMode::Ip(IP), DialMode::Dns]);
        let DialPlan::Plan(c) = &p else {
            unreachable!()
        };
        assert_eq!(c[1].start_delay_sec, core::time::Duration::from_secs(1));
        assert_eq!(c[1].timeout, core::time::Duration::from_secs(5));
    }

    // Go treats only an empty candidate list as "no plan" (`client.go:106`).
    #[test]
    fn only_an_empty_plan_is_use_dns() {
        assert_eq!(plan(r#"{"Candidates":[]}"#), DialPlan::UseDns);
        assert_eq!(plan(r#"{"Candidates":null}"#), DialPlan::UseDns);
        assert_eq!(plan(r#"{}"#), DialPlan::UseDns);
        let p = plan(r#"{"Candidates":[{"DialStartDelaySec":2,"DialTimeoutSec":5}]}"#);
        assert_eq!(modes(&p), [DialMode::Dns]);
    }

    // Go tests `cand.ACEHost != ""` (`client.go:123,427`).
    #[test]
    fn empty_ace_host_is_not_ace() {
        let p = plan(
            r#"{"Candidates":[
                {"IP":"192.0.2.1","ACEHost":"","DialTimeoutSec":5,"Priority":2},
                {"ACEHost":"","DialTimeoutSec":5,"Priority":1}]}"#,
        );
        assert_eq!(modes(&p), [DialMode::Ip(IP), DialMode::Dns]);
    }

    #[test]
    fn ace_keeps_the_proxy_ip() {
        let p = plan(
            r#"{"Candidates":[
                {"IP":"192.0.2.1","ACEHost":"ace.example","DialTimeoutSec":5,"Priority":2},
                {"ACEHost":"ace.example","DialTimeoutSec":5,"Priority":1}]}"#,
        );
        assert_eq!(
            modes(&p),
            [
                DialMode::Ace {
                    host: "ace.example".into(),
                    ip: Some(IP)
                },
                DialMode::Ace {
                    host: "ace.example".into(),
                    ip: None
                },
            ]
        );
    }
}
