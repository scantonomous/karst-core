//! What an update downloads: the targets the latest snapshot's packages need,
//! plus any named with `--ecosystem`, and what has no target.

use std::collections::{BTreeMap, BTreeSet};

use karst_base::artifact::Distro;
use karst_base::package::Ecosystem;

use crate::target::{Archive, Target, Unsupported, target_for};

/// One artifact's packages, as planning sees them: its distribution and the ecosystems of its
/// packages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtifactEcosystems {
    pub distro: Option<Distro>,
    pub ecosystems: BTreeSet<Ecosystem>,
}

/// The update's targets, and what needed advisories but has none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub targets: BTreeSet<Target>,
    /// Each with how many artifacts it concerns.
    pub gaps: BTreeMap<Unsupported, u64>,
}

impl Plan {
    /// The archives to download, each once.
    pub fn archives(&self) -> BTreeSet<Archive> {
        self.targets.iter().map(Target::archive).collect()
    }

    /// Adds a target named on the command line.
    pub fn add(&mut self, target: Target) {
        self.targets.insert(target);
    }
}

/// The plan for these artifacts: one target per (ecosystem, distribution release) their
/// packages need, and a gap for each that has none.
pub fn plan(artifacts: impl IntoIterator<Item = ArtifactEcosystems>) -> Plan {
    let mut plan = Plan::default();
    for artifact in artifacts {
        let mut gaps = BTreeSet::new();
        for ecosystem in &artifact.ecosystems {
            match target_for(ecosystem, artifact.distro.as_ref()) {
                Ok(target) => {
                    plan.targets.insert(target);
                }
                Err(gap) => {
                    gaps.insert(gap);
                }
            }
        }
        // Counted once per artifact, however many of its packages share the gap.
        for gap in gaps {
            *plan.gaps.entry(gap).or_default() += 1;
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact(distro: Option<(&str, &str)>, ecosystems: &[Ecosystem]) -> ArtifactEcosystems {
        ArtifactEcosystems {
            distro: distro.map(|(id, version)| Distro {
                id: id.to_owned(),
                version_id: Some(version.to_owned()),
            }),
            ecosystems: ecosystems.iter().cloned().collect(),
        }
    }

    #[test]
    fn a_snapshot_maps_to_targets_and_gaps() {
        let plan = plan([
            // A Debian 12 image running Python.
            artifact(Some(("debian", "12")), &[Ecosystem::Deb, Ecosystem::PyPI]),
            // Another Debian 12 image, and an Ubuntu one: Debian once, Ubuntu once.
            artifact(Some(("debian", "12")), &[Ecosystem::Deb]),
            artifact(Some(("ubuntu", "22.04")), &[Ecosystem::Deb, Ecosystem::Npm]),
            // A Lambda package: no distribution, language packages only.
            artifact(None, &[Ecosystem::PyPI, Ecosystem::Go]),
            // Two Amazon Linux 2023 images: one table, from Amazon's own advisories.
            artifact(Some(("amzn", "2023")), &[Ecosystem::Rpm, Ecosystem::PyPI]),
            artifact(Some(("amzn", "2023")), &[Ecosystem::Rpm]),
            // Two Amazon Linux 1 images and a conda environment: gaps, counted per artifact.
            artifact(Some(("amzn", "2018.03")), &[Ecosystem::Rpm]),
            artifact(Some(("amzn", "2018.03")), &[Ecosystem::Rpm]),
            artifact(None, &[Ecosystem::Conda, Ecosystem::Binary]),
        ]);
        let keys: Vec<&str> = plan.targets.iter().map(Target::key).collect();
        assert_eq!(
            keys,
            [
                "PyPI",
                "npm",
                "Go",
                "Debian:12",
                "Ubuntu:22.04",
                "Amazon Linux:2023"
            ]
        );
        let archives: Vec<&str> = plan.archives().iter().map(|a| a.name()).collect();
        assert_eq!(
            archives,
            ["PyPI", "npm", "Go", "Debian", "Ubuntu", "Amazon Linux"]
        );
        let gaps: Vec<(String, u64)> = plan
            .gaps
            .iter()
            .map(|(g, n)| (g.what.clone(), *n))
            .collect();
        assert_eq!(
            gaps,
            [
                ("binary".to_owned(), 1),
                ("conda".to_owned(), 1),
                ("rpm on amzn 2018.03".to_owned(), 2),
            ]
        );
    }

    #[test]
    fn two_releases_of_one_distribution_share_an_archive() -> Result<(), String> {
        let mut plan = plan([
            artifact(Some(("debian", "12")), &[Ecosystem::Deb]),
            artifact(Some(("debian", "11")), &[Ecosystem::Deb]),
        ]);
        plan.add(Target::parse("Debian:12")?);
        plan.add(Target::parse("crates.io")?);
        assert_eq!(plan.targets.len(), 3);
        let archives: Vec<&str> = plan.archives().iter().map(|a| a.name()).collect();
        assert_eq!(archives, ["crates.io", "Debian"]);
        Ok(())
    }

    #[test]
    fn nothing_cataloged_plans_nothing() {
        let plan = plan(Vec::new());
        assert!(plan.targets.is_empty() && plan.gaps.is_empty());
    }
}
