//! AWS S3 endpoints, recognized by host name: which partition a host belongs
//! to, and whether it is a base URL for general purpose buckets. The check
//! that two prefixes reach one service ([`super::prefix::same_storage`]) and
//! the one that lets a listing be divided ([`super::listing::aws_endpoint`])
//! both read it, so that they agree about what AWS is.

/// A group of AWS regions with its own accounts and its own bucket names: a
/// name is one bucket throughout a partition and another bucket in the next,
/// and no request copies from one partition to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Partition {
    /// Commercial AWS (`amazonaws.com`, non-GovCloud regions).
    Standard,
    /// AWS GovCloud (US) (`amazonaws.com`, `us-gov-*` regions).
    GovCloud,
    /// AWS China (`amazonaws.com.cn`, `cn-*` regions).
    China,
    /// AWS European Sovereign Cloud (`amazonaws.eu`, `eusc-*` regions).
    EuropeanSovereign,
}

impl Partition {
    /// The partition of the region a client without an endpoint signs for.
    pub(crate) fn of_region(region: &str) -> Self {
        if region.starts_with("cn-") {
            Self::China
        } else if region.starts_with("us-gov-") {
            Self::GovCloud
        } else if region.starts_with("eusc-") {
            Self::EuropeanSovereign
        } else {
            Self::Standard
        }
    }
}

/// What an AWS S3 host name says about the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub partition: Partition,
    /// Whether the host is a base URL for general purpose buckets, which the
    /// client addresses path-style: global, regional, legacy dash-regional,
    /// dual-stack and FIPS endpoints
    /// (https://docs.aws.amazon.com/general/latest/gr/s3.html), and the bucket
    /// role of a VPC interface endpoint
    /// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/privatelink-interface-endpoints.html).
    pub general_purpose: bool,
}

/// The AWS S3 endpoint that `host` names, a lowercase host name without a
/// port. Besides the endpoints for general purpose buckets, these are S3's
/// other service endpoints in the partition: Transfer Acceleration
/// (`s3-accelerate`), access points (`s3-accesspoint`), directory buckets
/// (`s3express-*`), Object Lambda, Outposts, and the access point and
/// control roles of a VPC interface endpoint. A host that already names a
/// bucket, such as `BUCKET.s3.REGION.amazonaws.com`, is not one: path-style
/// requests to it name keys of that bucket.
pub(crate) fn endpoint(host: &str) -> Option<Endpoint> {
    let labels: Vec<&str> = host.split('.').collect();
    let (rest, partition) = match labels.as_slice() {
        [rest @ .., "amazonaws", "com"] => {
            let gov = rest
                .iter()
                .any(|l| l.starts_with("us-gov-") || l.contains("-us-gov-"));
            (
                rest,
                if gov {
                    Partition::GovCloud
                } else {
                    Partition::Standard
                },
            )
        }
        [rest @ .., "amazonaws", "com", "cn"] => (rest, Partition::China),
        [rest @ .., "amazonaws", "eu"] => (rest, Partition::EuropeanSovereign),
        _ => return None,
    };
    let interface = |endpoint: &str, r: &str| endpoint.starts_with("vpce-") && region(r);
    let general_purpose = match rest {
        ["s3"] | ["s3-external-1"] => true,
        ["s3" | "s3-fips", r] | ["s3" | "s3-fips", "dualstack", r] => region(r),
        ["bucket", endpoint, "s3", r, "vpce"] => interface(endpoint, r),
        [legacy] => legacy
            .strip_prefix("s3-fips-")
            .or_else(|| legacy.strip_prefix("s3-"))
            .is_some_and(region),
        _ => false,
    };
    let s3 = general_purpose
        || match rest {
            ["accesspoint" | "control", endpoint, "s3", r, "vpce"] => interface(endpoint, r),
            [service, ..] => {
                *service == "s3" || service.starts_with("s3-") || service.starts_with("s3express-")
            }
            [] => false,
        };
    s3.then_some(Endpoint {
        partition,
        general_purpose,
    })
}

/// Whether requests to `host` reach S3 on AWS, at one of its [endpoints](endpoint) or under the
/// name of a bucket or an access point there, which can have dots.
pub(crate) fn is_reached_at(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let mut hosts = std::iter::successors(Some(&*host), |host| Some(host.split_once('.')?.1));
    hosts.any(|host| endpoint(host).is_some())
}

/// Whether a host label is written as a region name is, such as `us-east-1`,
/// `us-gov-west-1`, or `eusc-de-east-1`.
fn region(label: &str) -> bool {
    label.split('-').next().is_some_and(|area| {
        (area.len() == 2 && area.bytes().all(|b| b.is_ascii_lowercase())) || area == "eusc"
    }) && label.len() > 3
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && label.ends_with(|c: char| c.is_ascii_digit())
        && !label.contains("--")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_have_hosts_of_their_own() {
        for (host, reached) in [
            ("s3.us-west-2.amazonaws.com", true),
            ("bucket.s3.us-west-2.amazonaws.com", true),
            ("Bucket.S3.us-west-2.amazonaws.com", true),
            ("a.bucket.s3.dualstack.us-west-2.amazonaws.com", true),
            ("bucket.s3.amazonaws.com", true),
            ("bucket.s3-accelerate.amazonaws.com", true),
            ("point-123.s3-accesspoint.us-east-1.amazonaws.com", true),
            (
                "b--usw2-az1--x-s3.s3express-usw2-az1.us-west-2.amazonaws.com",
                true,
            ),
            ("bucket.s3.cn-north-1.amazonaws.com.cn", true),
            ("ec2-192-0-2-1.compute-1.amazonaws.com", false),
            ("s3.example.com", false),
            ("bucket.s3.us-west-2.amazonaws.com.example", false),
            ("127.0.0.1", false),
            ("localhost", false),
        ] {
            assert_eq!(is_reached_at(host), reached, "{host}");
        }
    }

    #[test]
    fn hosts_name_their_partition_and_whether_they_serve_general_purpose_buckets() {
        use Partition::{China, EuropeanSovereign, GovCloud, Standard};
        for (host, partition, general_purpose) in [
            ("s3.amazonaws.com", Standard, true),
            ("s3-external-1.amazonaws.com", Standard, true),
            ("s3.us-west-2.amazonaws.com", Standard, true),
            ("s3-us-west-2.amazonaws.com", Standard, true),
            ("s3.dualstack.eu-central-1.amazonaws.com", Standard, true),
            ("s3-fips.us-gov-west-1.amazonaws.com", GovCloud, true),
            ("s3-fips-us-gov-west-1.amazonaws.com", GovCloud, true),
            ("s3.us-gov-east-1.amazonaws.com", GovCloud, true),
            ("s3-us-gov-west-1.amazonaws.com", GovCloud, true),
            (
                "bucket.vpce-1a2b3c4d-5e6f.s3.us-gov-west-1.vpce.amazonaws.com",
                GovCloud,
                true,
            ),
            ("s3-fips.dualstack.us-east-1.amazonaws.com", Standard, true),
            (
                "bucket.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com",
                Standard,
                true,
            ),
            ("s3.cn-north-1.amazonaws.com.cn", China, true),
            ("s3.dualstack.cn-northwest-1.amazonaws.com.cn", China, true),
            (
                "bucket.vpce-1a2b3c4d-5e6f.s3.cn-north-1.vpce.amazonaws.com.cn",
                China,
                true,
            ),
            ("s3.eusc-de-east-1.amazonaws.eu", EuropeanSovereign, true),
            (
                "s3.dualstack.eusc-de-east-1.amazonaws.eu",
                EuropeanSovereign,
                true,
            ),
            (
                "bucket.vpce-1a2b3c4d-5e6f.s3.eusc-de-east-1.vpce.amazonaws.eu",
                EuropeanSovereign,
                true,
            ),
            // S3, but not a path-style base for general purpose buckets.
            ("s3-accelerate.amazonaws.com", Standard, false),
            ("s3-accelerate.dualstack.amazonaws.com", Standard, false),
            ("s3express-control.us-west-2.amazonaws.com", Standard, false),
            (
                "s3express-usw2-az1.us-west-2.amazonaws.com",
                Standard,
                false,
            ),
            ("s3-accesspoint.us-east-1.amazonaws.com", Standard, false),
            ("s3-accesspoint.cn-north-1.amazonaws.com.cn", China, false),
            ("s3-outposts.us-east-1.amazonaws.com", Standard, false),
            ("s3-object-lambda.us-east-1.amazonaws.com", Standard, false),
            (
                "accesspoint.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com",
                Standard,
                false,
            ),
            (
                "accesspoint.vpce-1a2b3c4d-5e6f.s3.cn-northwest-1.vpce.amazonaws.com.cn",
                China,
                false,
            ),
            (
                "control.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com",
                Standard,
                false,
            ),
        ] {
            assert_eq!(
                endpoint(host),
                Some(Endpoint {
                    partition,
                    general_purpose
                }),
                "{host}"
            );
        }
        for host in [
            "amazonaws.com",
            "s3.amazonaws.com.example.org",
            "s3.us-east-1.amazonaws.co",
            "evils3.us-east-1.amazonaws.com",
            "account.r2.cloudflarestorage.com",
            "minio.example.internal",
            "localhost",
            // Hosts that name a bucket, an access point or another service.
            "bucket.s3.us-east-1.amazonaws.com",
            "my.dotted.bucket.s3.amazonaws.com",
            "bucket--usw2-az1--x-s3.s3express-usw2-az1.us-west-2.amazonaws.com",
            "ap-123456789012.s3-accesspoint.us-east-1.amazonaws.com",
            "vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com",
            "bucket.vpce-1a2b3c4d-5e6f.vpce-svc-0123.us-east-1.vpce.amazonaws.com",
            "bucket.other-1a2b3c4d.s3.us-east-1.vpce.amazonaws.com",
            "ec2.us-east-1.amazonaws.com",
        ] {
            assert_eq!(endpoint(host), None, "{host}");
        }
    }

    #[test]
    fn a_region_names_its_partition() {
        assert_eq!(Partition::of_region("cn-north-1"), Partition::China);
        assert_eq!(Partition::of_region("cn-northwest-1"), Partition::China);
        assert_eq!(Partition::of_region("us-gov-west-1"), Partition::GovCloud);
        assert_eq!(Partition::of_region("us-gov-east-1"), Partition::GovCloud);
        assert_eq!(
            Partition::of_region("eusc-de-east-1"),
            Partition::EuropeanSovereign
        );
        for region in ["us-east-1", "eu-central-1", "auto", ""] {
            assert_eq!(
                Partition::of_region(region),
                Partition::Standard,
                "{region}"
            );
        }
    }
}
