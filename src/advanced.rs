//! Public advanced controls. Limits constrain tuning; integrity is independent.
use crate::hashing::HashAlgorithm;
use crate::transfer_tuning::{count, pairs, set_once as once};
use anyhow::{bail, Context, Result};
use std::str::FromStr;

pub(crate) const RESOURCE_HELP: &str = "Set ceilings with comma-separated KEY=VALUE pairs; syq still tunes automatically below them. Keys:\n\nbandwidth=RATE: total transfer rate; plain numbers are KiB/s, K/M/G use powers of 1024, and 0 means no limit. SSH and TCP copies count compressed bytes.\nnice=N: how much of its best speed, 0..100 percent, a copy over SSH, TCP or UDP gives up at most while others want the network (default 0).\nworkers=N: filesystem copy workers, 1..65536.\ns3-requests=N: simultaneous S3 data requests, 1..65536.\ns3-objects=N: S3 objects in progress, 1..65536.\ns3-parts-per-object=N: simultaneous parts or ranges per S3 object, 1..1024.\n\nA count cannot also be fixed with --performance-tuning. Limits are not saved.";
/// rsync copies never use S3.
pub(crate) const RSYNC_RESOURCE_HELP: &str = "Set ceilings with comma-separated KEY=VALUE pairs; syq still tunes automatically below them. Keys:\n\nbandwidth=RATE: total transfer rate; plain numbers are KiB/s, K/M/G use powers of 1024, and 0 means no limit. SSH and TCP copies count compressed bytes.\nnice=N: how much of its best speed, 0..100 percent, a copy over SSH, TCP or UDP gives up at most while others want the network (default 0).\nworkers=N: filesystem copy workers, 1..65536.\n\nA count cannot also be fixed with --performance-tuning. Limits are not saved.";
pub(crate) const INTEGRITY_HELP: &str = "Check data as it is copied, using transfer=blake3, sha256, md5, or xxh3-128 (default transfer=off). To check whole finished files, use expected_hash in a mapping.";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResourceLimits {
    pub bandwidth: Option<String>,
    /// What part of a busy line to leave to others, in percent.
    pub nice: Option<u8>,
    pub workers: Option<usize>,
    pub s3_requests: Option<usize>,
    pub s3_object_workers: Option<usize>,
    pub s3_part_workers: Option<usize>,
}
impl FromStr for ResourceLimits {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let mut result = Self::default();
        for (key, value) in pairs(s)? {
            match key {
                "bandwidth" => {
                    crate::bwlimit::parse_rate(value)?;
                    once(&mut result.bandwidth, value.to_owned(), key)?;
                }
                "nice" => {
                    let nice = value.parse().ok().filter(|nice| *nice <= 100);
                    let nice = nice.context("nice must be a whole number from 0 to 100")?;
                    once(&mut result.nice, nice, key)?;
                }
                "workers" => once(&mut result.workers, count(value, key, 65536)?, key)?,
                "s3-requests" => once(&mut result.s3_requests, count(value, key, 65536)?, key)?,
                "s3-objects" => once(
                    &mut result.s3_object_workers,
                    count(value, key, 65536)?,
                    key,
                )?,
                "s3-parts-per-object" => {
                    once(&mut result.s3_part_workers, count(value, key, 1024)?, key)?
                }
                _ => bail!("unknown resource limit {key:?}"),
            }
        }
        Ok(result)
    }
}
impl std::fmt::Display for ResourceLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut fields = Vec::new();
        if let Some(n) = &self.bandwidth {
            fields.push(format!("bandwidth={n}"));
        }
        if let Some(nice) = self.nice {
            fields.push(format!("nice={nice}"));
        }
        for (key, value) in [
            ("workers", self.workers),
            ("s3-requests", self.s3_requests),
            ("s3-objects", self.s3_object_workers),
            ("s3-parts-per-object", self.s3_part_workers),
        ] {
            if let Some(value) = value {
                fields.push(format!("{key}={value}"));
            }
        }
        write!(f, "{}", fields.join(","))
    }
}
impl ResourceLimits {
    pub fn validate(
        &self,
        tuning: crate::transfer_tuning::TransferTuning,
        s3: bool,
        removal: bool,
    ) -> Result<()> {
        if self.workers.is_some() && (s3 || removal) {
            bail!("resource-limits workers requires a filesystem copy");
        }
        if self.nice.is_some_and(|nice| nice > 0) && (s3 || removal) {
            bail!("resource-limits nice requires a copy between filesystems");
        }
        if !s3
            && (self.s3_requests.is_some()
                || self.s3_object_workers.is_some()
                || self.s3_part_workers.is_some())
        {
            bail!("S3 resource limits require an S3 endpoint");
        }
        for (key, limit, fixed) in [
            ("workers", self.workers, tuning.workers),
            ("s3-requests", self.s3_requests, tuning.s3_requests),
            (
                "s3-objects",
                self.s3_object_workers,
                tuning.s3_object_workers,
            ),
            (
                "s3-parts-per-object",
                self.s3_part_workers,
                tuning.s3_part_workers,
            ),
        ] {
            if limit.is_some() && fixed.is_some() {
                bail!("--resource-limits {key} conflicts with --performance-tuning {key}");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct IntegrityChecking {
    pub transfer: Option<HashAlgorithm>,
}
impl FromStr for IntegrityChecking {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        if s.split(',').any(|part| part.trim().starts_with("compare=")) {
            bail!("--integrity-checking compare=... was replaced by --compare");
        }
        let value = s
            .strip_prefix("transfer=")
            .ok_or_else(|| anyhow::anyhow!("expected transfer=ALGORITHM or transfer=off"))?;
        let transfer = if value == "off" {
            None
        } else {
            Some(value.parse()?)
        };
        Ok(Self { transfer })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_counts_validate_and_round_trip() {
        let limits: ResourceLimits =
            "bandwidth=10M,nice=50,workers=4,s3-requests=8,s3-objects=3,s3-parts-per-object=2"
                .parse()
                .unwrap();
        assert_eq!(
            limits.to_string().parse::<ResourceLimits>().unwrap(),
            limits
        );
        for (key, max) in [
            ("workers", 65536),
            ("s3-requests", 65536),
            ("s3-objects", 65536),
            ("s3-parts-per-object", 1024),
        ] {
            for bad in [
                "0".to_string(),
                "-1".to_string(),
                "1.5".to_string(),
                (max + 1).to_string(),
            ] {
                assert!(format!("{key}={bad}").parse::<ResourceLimits>().is_err());
            }
            assert!(format!("{key}={max}").parse::<ResourceLimits>().is_ok());
            assert!(format!("{key}=1,{key}=2")
                .parse::<ResourceLimits>()
                .is_err());
            let limits: ResourceLimits = format!("{key}=4").parse().unwrap();
            for fixed in [2, 4, 8] {
                let tuning = format!("{key}={fixed}").parse().unwrap();
                let error = limits
                    .validate(tuning, key.starts_with("s3-"), false)
                    .unwrap_err();
                assert!(error.to_string().contains("conflicts"), "{error}");
            }
        }
        assert!("workers=4"
            .parse::<ResourceLimits>()
            .unwrap()
            .validate("request-size=1M".parse().unwrap(), false, false)
            .is_ok());
    }

    #[test]
    fn a_copy_between_filesystems_can_be_nice() {
        for bad in ["-1", "101", "1.5", "50%", "yes"] {
            let error = format!("nice={bad}").parse::<ResourceLimits>().unwrap_err();
            let error = error.to_string();
            assert!(error.contains("whole number from 0 to 100"), "{error}");
        }
        assert!("nice=1,nice=1".parse::<ResourceLimits>().is_err());
        for nice in [0, 1, 100] {
            let limits: ResourceLimits = format!("nice={nice}").parse().unwrap();
            assert_eq!(limits.nice, Some(nice));
            let validate = |s3, removal| limits.validate(Default::default(), s3, removal);
            assert!(validate(false, false).is_ok());
            // Nothing asks others to be nice to.
            assert_eq!(validate(true, false).is_ok(), nice == 0);
            assert_eq!(validate(false, true).is_ok(), nice == 0);
        }
    }
}
