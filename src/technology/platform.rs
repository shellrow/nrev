//! OS family and release evidence from the responding network stack and services.
use super::{EndpointInventory, EvidenceRef, Fact, KnowledgeBase, observe};
use crate::model::{EndpointResult, EndpointState, TargetReport, TcpIpObservation, Transport};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Serialize)]
pub struct ServicePlatform {
    pub family: String,
    pub environment: String,
    pub declared_release: Option<String>,
    pub evidence: EvidenceRef,
}

#[derive(Debug, Serialize)]
pub struct StackMatch {
    /// None refers to the target-level fingerprint in an older report.
    pub port: Option<u16>,
    pub family: String,
    pub profile: String,
    /// A different receive window required a matching service declaration on this port.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub window_variant: bool,
    pub source: String,
}

/// A release declared by a service or compatible with a reviewed vendor reference.
#[derive(Debug, Serialize)]
pub struct ReleaseHint {
    pub platform: String,
    pub candidates: Vec<String>,
    pub basis: &'static str,
    pub port: u16,
    pub evidence: EvidenceRef,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct OperatingSystem {
    pub status: &'static str,
    /// Family of the responding TCP stack, when the evidence agrees.
    pub family: Option<String>,
    pub stack_matches: Vec<StackMatch>,
    /// Service environment hints are located under the corresponding endpoint.
    pub service_families: Vec<String>,
    /// Distributions named by responding Linux services.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub distributions: BTreeSet<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub release_hints: Vec<ReleaseHint>,
}

impl KnowledgeBase {
    pub(super) fn operating_system(
        &self,
        target: &TargetReport,
        endpoints: &[EndpointInventory],
    ) -> OperatingSystem {
        let mut stack_matches = Vec::new();
        let mut endpoint_fingerprints = false;
        // Inventory entries are built in the same port order as the endpoint map.
        for ((&port, endpoint), inventory) in target.endpoints.iter().zip(endpoints) {
            if let Some(fp) = &endpoint.fingerprint {
                endpoint_fingerprints = true;
                if endpoint.state == EndpointState::Open && endpoint.transport == Transport::Syn {
                    self.stack_matches(
                        fp,
                        Some(port),
                        &inventory.service_platforms,
                        &mut stack_matches,
                    );
                }
            }
        }
        if !endpoint_fingerprints && let Some(fp) = &target.fingerprint {
            self.stack_matches(fp, None, &[], &mut stack_matches);
        }
        let stacks: BTreeSet<_> = stack_matches.iter().map(|s| &s.family).collect();
        let services: BTreeSet<_> = endpoints
            .iter()
            .filter(|ep| ep.state == EndpointState::Open)
            .flat_map(|ep| ep.service_platforms.iter().map(|s| &s.family))
            .collect();
        let families: BTreeSet<_> = stacks.union(&services).collect();
        let (status, family) = if families.len() > 1 {
            ("conflicting", None)
        } else if let Some(family) = stacks.first() {
            (
                if services.is_empty() {
                    "stack_inference"
                } else {
                    "corroborated_family"
                },
                Some((*family).clone()),
            )
        } else if services.is_empty() {
            ("unknown", None)
        } else {
            ("service_hint_only", None)
        };
        let mut release_hints = Vec::new();
        let mut distributions = BTreeSet::new();
        if let Some(os_family) = family.as_ref().or_else(|| services.first().copied())
            && status != "conflicting"
        {
            let stack_ports: BTreeSet<_> = stack_matches.iter().filter_map(|m| m.port).collect();
            for ep in endpoints
                .iter()
                .filter(|ep| ep.state == EndpointState::Open)
            {
                let mut eligible = stack_ports.contains(&ep.port);
                for declaration in &ep.service_platforms {
                    if declaration.family != *os_family {
                        continue;
                    }
                    eligible = true;
                    if os_family == "linux" {
                        distributions.insert(declaration.environment.clone());
                    }
                    if let Some(release) = &declaration.declared_release {
                        release_hints.push(ReleaseHint {
                            platform: declaration.environment.clone(),
                            candidates: vec![release.clone()],
                            basis: "service_declaration",
                            port: ep.port,
                            evidence: declaration.evidence.clone(),
                            sources: Vec::new(),
                        });
                    }
                }
                if !eligible {
                    continue;
                }
                for fact in &ep.observed {
                    if let Some(hint) =
                        self.release_hint(os_family, &target.endpoints[&ep.port], fact)
                    {
                        release_hints.push(hint);
                    }
                }
            }
        }
        OperatingSystem {
            status,
            family,
            distributions,
            release_hints,
            service_families: services.into_iter().cloned().collect(),
            stack_matches,
        }
    }

    fn release_hint(&self, family: &str, ep: &EndpointResult, fact: &Fact) -> Option<ReleaseHint> {
        let lookup = |signal: &str, value: &str| {
            self.release_index
                .get(value)?
                .iter()
                .map(|&i| &self.db.release_rules[i])
                .find(|r| r.family == family && r.signal == signal)
        };
        let (rule, basis) = match fact.name {
            "ssh.protocol" => {
                let EvidenceRef::Probe { observation, .. } = fact.evidence else {
                    return None;
                };
                let (ident, _, _) = observe::ssh_identification(ep.observations.get(observation)?)?;
                let rule = lookup("ssh_ident", ident)
                    .or_else(|| lookup("ssh_package_series", package_series(ident)?))?;
                (rule, "vendor_package")
            }
            "bonjour.osxvers" => (lookup(fact.name, &fact.value)?, "advertised_build_series"),
            "smb.negotiated_cipher" => (lookup(fact.name, &fact.value)?, "protocol_capability"),
            _ => return None,
        };
        Some(ReleaseHint {
            platform: rule.platform.clone(),
            candidates: rule.candidates.clone(),
            basis,
            port: ep.port,
            evidence: fact.evidence.clone(),
            sources: rule.sources.clone(),
        })
    }

    fn stack_matches(
        &self,
        fp: &TcpIpObservation,
        port: Option<u16>,
        declarations: &[ServicePlatform],
        matches: &mut Vec<StackMatch>,
    ) {
        if fp.transport != Transport::Syn
            || !fp.response_observed
            || !fp.handshake_observed
            || !fp.syn_ack_seen
            || fp.rst_seen
            || fp.sack_permitted != Some(true)
            || fp.window_scale.is_none_or(|v| v > 14)
            || matches!(fp.mss, None | Some(0))
            || !fp.window_size.is_some_and(|v| (1..=65535).contains(&v))
        {
            return;
        }
        let (Some(order), Some(ttl)) = (fp.tcp_option_order.as_deref(), fp.ttl_hint) else {
            return;
        };
        let Some(profiles) = self.stack_index.get(order) else {
            return;
        };
        if let Some(set) = &fp.tcp_option_set
            && (set.len() > 128 || !crate::fingerprint::tcp_option_sets_equal(order, set))
        {
            return;
        }
        let has_timestamps = order.split(',').any(|t| t == "TS");
        let previous = matches.len();
        let mut window_variants = Vec::new();
        for &index in profiles {
            let profile = &self.db.stack_profiles[index];
            if profile
                .ttl_class
                .checked_sub(ttl)
                .is_none_or(|hops| hops > 24)
                || fp.ttl_class.is_some_and(|class| class != profile.ttl_class)
                || profile
                    .window_scale
                    .is_some_and(|scale| Some(scale) != fp.window_scale)
                || has_timestamps != fp.timestamps.unwrap_or(false)
            {
                continue;
            }
            let window_variant = profile
                .window
                .is_some_and(|w| Some(u32::from(w)) != fp.window_size);
            let destination = if window_variant {
                if declarations.is_empty() || profile.window_scale.is_none() {
                    continue;
                }
                &mut window_variants
            } else {
                &mut *matches
            };
            destination.push(StackMatch {
                window_variant,
                port,
                family: profile.family.clone(),
                profile: profile.id.clone(),
                source: profile.source.clone(),
            });
        }
        if matches.len() == previous
            && let Some(candidate) = window_variants.first()
            && window_variants.iter().all(|m| m.family == candidate.family)
            && declarations.iter().all(|d| d.family == candidate.family)
        {
            matches.extend(window_variants);
        }
    }
}

// Only strip a numeric vendor upload revision. Local rebuilds and backport suffixes
// retain their complete identity and cannot match a reviewed distribution series.
fn package_series(ident: &str) -> Option<&str> {
    let (base, revision) = if let Some((_, upload)) = ident.split_once(" Ubuntu-") {
        if !upload.contains('.') {
            return Some(ident);
        }
        ident.rsplit_once('.')?
    } else if ident.contains(" Debian-") && ident.contains("+deb") {
        ident.rsplit_once('u')?
    } else {
        return None;
    };
    (!revision.is_empty() && revision.len() <= 4 && revision.bytes().all(|b| b.is_ascii_digit()))
        .then_some(base)
}
