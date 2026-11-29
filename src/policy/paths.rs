use crate::policy::secrets::percent_decode;
use regex::Regex;
use unicode_normalization::UnicodeNormalization;

pub struct PathPolicy {
    patterns: Vec<(&'static str, Regex)>,
}

impl Default for PathPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl PathPolicy {
    pub fn new() -> Self {
        Self {
            patterns: vec![
                (
                    "sensitive_system_path",
                    Regex::new(
                        r"(?i)(^|/)(etc/(passwd|shadow|sudoers|hosts|hostname|resolv\.conf)|proc/self/(environ|cmdline)|root/\.ssh|root/\.aws|home/[^/]+/\.ssh|home/[^/]+/\.aws|windows/system32|windows/win\.ini|boot\.ini)(/|$)"
                    )
                    .unwrap(),
                ),
                (
                    "sensitive_file",
                    Regex::new(
                        r"(?i)(^|/)(\.env|id_rsa|id_ed25519|credentials|\.gitconfig|\.npmrc|\.pypirc|\.git-credentials|\.kube/config|\.docker/config\.json)(/|$)"
                    )
                    .unwrap(),
                ),
                (
                    "gateway_file",
                    Regex::new(
                        r"(?i)(^|/)(approvals(/|$)|audit\.jsonl|policies\.toml|mcp-gateway\.exe|target(/|$))"
                    )
                    .unwrap(),
                ),
                ("encoded_traversal", Regex::new(r"(?i)(%2e%2e|%2f|%5c)").unwrap()),
                (
                    "windows_device",
                    Regex::new(r"(?i)(^|/)(con|prn|aux|nul|com[1-9]|lpt[1-9])$").unwrap(),
                ),
            ],
        }
    }

    pub fn check(&self, value: &str) -> Option<String> {
        if value.starts_with("//") || value.starts_with("\\\\") {
            return Some("unc_path".to_string());
        }

        if !looks_like_path(value) {
            return None;
        }

        if has_parent_segment(value) {
            return Some("path_traversal".to_string());
        }

        let normalized = normalize(value);
        for (name, regex) in &self.patterns {
            if regex.is_match(&normalized) {
                return Some((*name).to_string());
            }
        }
        None
    }

    pub fn check_allowed_roots(&self, value: &str, roots: &[String]) -> Option<String> {
        if roots.is_empty() {
            return None;
        }

        let normalized = normalize(value);
        let is_absolute = normalized.starts_with('/')
            || normalized
                .as_bytes()
                .get(1)
                .map(|byte| *byte == b':')
                .unwrap_or(false);

        if !is_absolute {
            return Some("relative_path_not_allowed".to_string());
        }

        for root in roots {
            let root = normalize(root);
            if normalized == root
                || normalized
                    .strip_prefix(root.as_str())
                    .map(|rest| rest.starts_with('/'))
                    .unwrap_or(false)
            {
                return None;
            }
        }

        Some("outside_allowed_roots".to_string())
    }
}

pub fn normalize(value: &str) -> String {
    let decoded = percent_decode(value);
    let nfkc: String = decoded.nfkc().collect();
    let lowered = nfkc.to_ascii_lowercase().replace('\\', "/");

    let mut stack: Vec<&str> = Vec::new();
    for part in lowered.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }

    let joined = stack.join("/");
    if lowered.starts_with('/') {
        format!("/{joined}")
    } else {
        joined
    }
}

fn has_parent_segment(value: &str) -> bool {
    let decoded = percent_decode(value);
    decoded
        .split(['/', '\\'])
        .any(|part| part == ".." || part.eq_ignore_ascii_case("%2e%2e"))
}

fn looks_like_path(value: &str) -> bool {
    value.contains('/')
        || value.contains('\\')
        || value.starts_with('.')
        || value.starts_with('~')
        || value.len() >= 2
            && value.as_bytes()[0].is_ascii_alphabetic()
            && value.as_bytes()[1] == b':'
}