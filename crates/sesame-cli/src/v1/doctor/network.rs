//! Network checks: the environment proxy policy every git and forge
//! transport resolves through.
//!
//! A proxy and its exemptions are the deployment's own, so each is a
//! measurement. The one verdict is a proxy with no exemption stated.

use sesame_workspace::v1::net::ProxyPolicy;

use super::{Check, Status};

const CATEGORY: &str = "network";

pub fn checks() -> Vec<Check> {
    match ProxyPolicy::from_env() {
        Ok(policy) => policy_checks(&policy),
        Err(e) => vec![Check::probe_failed(
            "network.proxy",
            CATEGORY,
            &anyhow::anyhow!("the proxy environment is not read: {e}"),
        )],
    }
}

fn policy_checks(policy: &ProxyPolicy) -> Vec<Check> {
    let mut results = vec![match policy.active_proxy() {
        Some(endpoint) => Check::new(
            "network.proxy",
            CATEGORY,
            Status::Info,
            format!("proxy={endpoint}"),
            "Measures: the HTTP proxy the environment states for git and forge transports.",
        ),
        None => Check::new(
            "network.proxy",
            CATEGORY,
            Status::Info,
            "proxy=none",
            "Measures: the HTTP proxy the environment states for git and forge transports. \
             Git's http.proxy setting applies where the environment states none.",
        ),
    }];

    let no_proxy = policy.no_proxy_entry_count();
    if policy.has_proxy() && no_proxy == 0 {
        results.push(Check::new(
            "network.no_proxy",
            CATEGORY,
            Status::Warn,
            "no-proxy-entries=0",
            "Expected: NO_PROXY set where a proxy is active. Impact: requests to local hosts \
             go through the proxy. Remediation: Set NO_PROXY to the hosts reached directly.",
        ));
    } else if no_proxy > 0 {
        results.push(Check::new(
            "network.no_proxy",
            CATEGORY,
            Status::Info,
            format!("no-proxy-entries={no_proxy}"),
            "Measures: the hosts NO_PROXY exempts from the proxy.",
        ));
    }

    if policy.has_conflicting_values() {
        results.push(Check::new(
            "network.proxy_schemes",
            CATEGORY,
            Status::Info,
            "proxy-schemes=distinct",
            "Measures: whether HTTP and HTTPS targets use one proxy endpoint. Here each has \
             its own.",
        ));
    }
    results
}
