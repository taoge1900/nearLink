//! The environment, constructed in one place.
//!
//! The connection path and a read-only report must resolve adaptations against the *same*
//! environment, or the report describes a machine that does not exist: it would show a rule in force
//! that the connection path does not apply, and the agent reading it would go looking for a
//! behaviour that was never there.
//!
//! One constructor, therefore, and the fact that it is this small is the point — the environment is
//! what a network observer can see, not what a program could guess.

use nearlink_plugin_abi::NetworkEnvironment;
use std::net::SocketAddr;

/// The environment to resolve against, from what the caller has actually observed.
///
/// `proven_ipv6_usable` is `true` only when something has *demonstrated* that traffic over the
/// machine's IPv6 address comes back. The ABI is explicit that having an address is not evidence of
/// being able to use it, and the honest default is `false`: a rule written for IPv6-unusable
/// networks then applies, which is a visible mistake, rather than a rule for usable ones applying
/// quietly on a machine where IPv6 does not work.
///
/// `isp` is `None` when it has not been resolved. Never guessed: an unknown carrier does not satisfy
/// a rule written for a named one, and `RecordStore` keeps it in a bucket of its own.
pub fn environment(
    local_addresses: Vec<SocketAddr>,
    proven_ipv6_usable: bool,
    isp: Option<String>,
) -> NetworkEnvironment {
    NetworkEnvironment {
        local_addresses,
        ipv6_usable: proven_ipv6_usable,
        isp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_usability_is_never_inferred_from_the_presence_of_an_address() {
        // The mistake this constructor exists to prevent: a machine with a global IPv6 address that
        // cannot actually pass traffic over it being described as IPv6-capable, so an IPv6-first
        // strategy is chosen for it and every attempt fails for a reason nobody can see.
        let with_address = environment(vec!["[2001:db8::1]:21118".parse().unwrap()], false, None);
        assert!(!with_address.ipv6_usable);
        assert_eq!(with_address.local_addresses.len(), 1);

        let proven = environment(Vec::new(), true, Some("China Unicom".into()));
        assert!(proven.ipv6_usable);
        assert_eq!(proven.isp.as_deref(), Some("China Unicom"));
    }

    #[test]
    fn an_unresolved_carrier_stays_absent_rather_than_becoming_a_placeholder() {
        // A placeholder would match a rule written for it and put this machine's outcomes in another
        // machine's bucket.
        assert_eq!(environment(Vec::new(), false, None).isp, None);
    }
}
