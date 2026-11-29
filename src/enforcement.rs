use crate::config::{EnforcementMode, Severity};
use crate::policy::Decision;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    Allow,
    SoftAllow,
    Deny,
}

/// Decide what to do with a non-allowed decision.
///
/// `failures` is the number of tolerated failures already consumed in the
/// current session. `grace` is the configured limit.
pub fn evaluate(
    mode: EnforcementMode,
    decision: &Decision,
    failures: u32,
    grace: u32,
    hard_severities: &[Severity],
) -> Enforcement {
    if decision.allowed {
        return Enforcement::Allow;
    }

    if decision.requires_approval {
        return Enforcement::Deny;
    }

    if mode == EnforcementMode::Strict {
        return Enforcement::Deny;
    }

    let hard_block = hard_severities.contains(&decision.severity)
        || matches!(
            decision.rule.as_deref(),
            Some("blocked_tools") | Some("allowlist")
        );

    if hard_block {
        return Enforcement::Deny;
    }

    match mode {
        EnforcementMode::Strict => Enforcement::Deny,
        EnforcementMode::MonitorAll => Enforcement::SoftAllow,
        EnforcementMode::JuniorTest => {
            if failures < grace {
                Enforcement::SoftAllow
            } else {
                Enforcement::Deny
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EnforcementMode;
    use crate::config::Severity;

    fn medium() -> Decision {
        Decision::deny("medium_rule", "medium failure", Severity::Medium)
    }

    #[test]
    fn junior_test_soft_allows_until_grace_then_denies() {
        let mode = EnforcementMode::JuniorTest;
        let hard = [Severity::Critical];

        assert_eq!(evaluate(mode, &medium(), 0, 2, &hard), Enforcement::SoftAllow);
        assert_eq!(evaluate(mode, &medium(), 1, 2, &hard), Enforcement::SoftAllow);
        assert_eq!(evaluate(mode, &medium(), 2, 2, &hard), Enforcement::Deny);
    }

    #[test]
    fn critical_is_always_hard_blocked() {
        let decision = Decision::deny("critical_rule", "critical", Severity::Critical);
        let hard = [Severity::Critical];

        assert_eq!(
            evaluate(EnforcementMode::JuniorTest, &decision, 0, 100, &hard),
            Enforcement::Deny
        );
        assert_eq!(
            evaluate(EnforcementMode::MonitorAll, &decision, 0, 100, &hard),
            Enforcement::Deny
        );
    }

    #[test]
    fn strict_denies_and_monitor_all_soft_allows() {
        let hard = [Severity::Critical];

        assert_eq!(
            evaluate(EnforcementMode::Strict, &medium(), 0, 100, &hard),
            Enforcement::Deny
        );
        assert_eq!(
            evaluate(EnforcementMode::MonitorAll, &medium(), 99, 0, &hard),
            Enforcement::SoftAllow
        );
    }

    #[test]
    fn blocklist_and_allowlist_are_hard_blocked() {
        let hard = [Severity::Critical];

        for rule in ["blocked_tools", "allowlist"] {
            let decision = Decision::deny(rule, "hard", Severity::High);
            assert_eq!(
                evaluate(EnforcementMode::MonitorAll, &decision, 0, 100, &hard),
                Enforcement::Deny
            );
        }
    }
}