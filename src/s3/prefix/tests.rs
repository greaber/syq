use super::*;
use std::collections::HashMap;

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    move |name| map.get(name).map(OsString::from)
}

fn scoped(text: &str) -> Scoped {
    text.parse().unwrap()
}

fn header(text: &str) -> ScopedHeader {
    text.parse().unwrap()
}

#[test]
fn prefixes_are_url_schemes_other_than_reserved_ones() {
    for text in ["s3://b", "r2://b", "b2://b", "my-store+x://b", "a1://b"] {
        assert!(is_storage(text), "{text}");
    }
    for text in [
        "https://example.com",
        "http://example.com",
        "file:///tmp",
        "ssh://host",
        "R2://b",
        "1a://b",
        "host",
        "user@host:22",
        "@laptop",
        "://b",
        "r_2://b",
    ] {
        assert!(!is_storage(text), "{text}");
    }
    assert_eq!(host_bucket("r2://bucket"), Some(("r2", "bucket")));
}

#[test]
fn endpoints_split_the_bucket_from_a_key_prefix() {
    let parse = |text| Endpoint::parse(text).map(|e| (e.prefix, e.bucket, e.path));
    let owned = |prefix: &str, bucket: &str, path: Option<&str>| {
        (
            prefix.to_owned(),
            bucket.to_owned(),
            path.map(str::to_owned),
        )
    };
    assert_eq!(parse("s3://bucket").unwrap(), owned("s3", "bucket", None));
    assert_eq!(parse("r2://bucket/").unwrap(), owned("r2", "bucket", None));
    assert_eq!(
        parse("r2://bucket/logs/2026/").unwrap(),
        owned("r2", "bucket", Some("logs/2026"))
    );
    assert_eq!(
        parse("r2://bucket//logs").unwrap(),
        owned("r2", "bucket", Some("logs"))
    );
    for invalid in [
        "r2://",
        "r2:///logs",
        "r2://bucket/a//b",
        "r2://bucket/../x",
        "r2://bucket/a/./b",
        "r2://bu cket",
    ] {
        assert!(parse(invalid).is_err(), "{invalid}");
    }
    assert_eq!(
        Endpoint::parse("r2://bucket/logs").unwrap().host(),
        "r2://bucket"
    );
}

#[test]
fn values_name_a_prefix_only_with_a_valid_prefix_and_a_value() {
    assert_eq!(
        scoped("r2=https://x.example"),
        Scoped(Some("r2".into()), "https://x.example".into())
    );
    assert_eq!(
        scoped("https://x.example"),
        Scoped(None, "https://x.example".into())
    );
    assert_eq!(scoped("us-east-1"), Scoped(None, "us-east-1".into()));
    // Base64 secrets may end in = or ==, and their text before an = is
    // rarely a valid prefix; either way they are never read as one.
    for secret in [
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY=",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEK==",
        "abcdefgh=",
        "abcdefgh==",
        "abc+def0-==",
    ] {
        assert_eq!(scoped(secret), Scoped(None, secret.into()), "{secret}");
    }
    // A prefix keeps any = in its value, including trailing padding.
    assert_eq!(
        scoped("aws=abcdefgh=="),
        Scoped(Some("aws".into()), "abcdefgh==".into())
    );
    assert_eq!(scoped("s3=a=b"), Scoped(Some("s3".into()), "a=b".into()));
    let ScopedHeader(prefix, Header(name, value)) =
        header("r2=Cache-Control: public, max-age=3600");
    assert_eq!(
        (prefix.as_deref(), name.as_str(), value.as_str()),
        (Some("r2"), "cache-control", "public, max-age=3600")
    );
    let ScopedHeader(prefix, Header(name, value)) = header("Cache-Control: max-age=3600");
    assert_eq!(
        (prefix, name.as_str(), value.as_str()),
        (None, "cache-control", "max-age=3600")
    );
    assert!("r2=".parse::<Scoped>().unwrap().0.is_none());
    assert!("".parse::<Scoped>().is_err());
    assert!("r2=101".parse::<ScopedRetries>().is_err());
    assert!("r2=100".parse::<ScopedRetries>().is_ok());
}

#[test]
fn options_and_variables_resolve_in_order_of_precedence() {
    let variables = env(&[
        (
            "SYQ_S3_ENDPOINT",
            "r2=https://r2.example| https://default.example |b2=https://b2.example",
        ),
        ("SYQ_S3_REGION", "r2=auto|us-west-2"),
        ("SYQ_S3_RETRIES", "r2=20"),
        ("SYQ_S3_ACCESS_KEY_ID", "r2=cf123|AKIADEFAULT"),
        (
            "SYQ_S3_SECRET_ACCESS_KEY",
            "r2=9xKp/abc+def==|wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY=",
        ),
        ("SYQ_S3_SESSION_TOKEN", "r2=token=="),
        (
            "SYQ_S3_WRITE_HEADER",
            "r2=Cache-Control: public, max-age=3600|r2=Content-Type: text/plain; charset=utf-8",
        ),
        ("SYQ_S3_HEADER", "X-Every: 1|r2=X-Every: 2"),
    ]);
    // Variables: a named prefix's entry, and for s3 the unnamed one.
    let resolved = resolve(&Given::default(), &["s3", "r2"], &variables).unwrap();
    let r2 = resolved.get("r2");
    assert_eq!(r2.endpoint.as_deref(), Some("https://r2.example"));
    assert_eq!(r2.region.as_deref(), Some("auto"));
    assert_eq!(r2.retries, Some(20));
    let credentials = r2.credentials.as_ref().unwrap();
    assert_eq!(credentials.access_key_id, "cf123");
    assert_eq!(credentials.secret_access_key, "9xKp/abc+def==");
    assert_eq!(credentials.session_token.as_deref(), Some("token=="));
    assert_eq!(
        r2.write_headers
            .iter()
            .map(|Header(name, value)| format!("{name}: {value}"))
            .collect::<Vec<_>>(),
        [
            "cache-control: public, max-age=3600",
            "content-type: text/plain; charset=utf-8"
        ]
    );
    assert_eq!(
        r2.headers
            .iter()
            .map(|Header(name, value)| format!("{name}: {value}"))
            .collect::<Vec<_>>(),
        ["x-every: 2"],
        "an unnamed variable entry is for s3 when the command names two prefixes"
    );
    let s3 = resolved.get("s3");
    assert_eq!(s3.endpoint.as_deref(), Some("https://default.example"));
    assert_eq!(s3.region.as_deref(), Some("us-west-2"));
    assert_eq!(s3.retries, None);
    assert_eq!(
        s3.credentials.as_ref().unwrap().secret_access_key,
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY="
    );
    assert!(s3.write_headers.is_empty());

    // With one prefix, unnamed entries apply to it, after named ones.
    let only = resolve(&Given::default(), &["b2"], &variables).unwrap();
    let b2 = only.get("b2");
    assert_eq!(b2.endpoint.as_deref(), Some("https://b2.example"));
    assert_eq!(b2.region.as_deref(), Some("us-west-2"));
    assert_eq!(
        b2.credentials.as_ref().unwrap().access_key_id,
        "AKIADEFAULT"
    );

    // Options come before variables, and a named option before an unnamed one.
    let given = Given {
        endpoint: vec![scoped("r2=https://option.example")],
        region: vec![scoped("eu-central-1")],
        retries: vec!["3".parse().unwrap()],
        headers: vec![header("X-Every: 3")],
        ..Default::default()
    };
    let resolved = resolve(&given, &["r2"], &variables).unwrap();
    let r2 = resolved.get("r2");
    assert_eq!(r2.endpoint.as_deref(), Some("https://option.example"));
    assert_eq!(r2.region.as_deref(), Some("eu-central-1"));
    assert_eq!(r2.retries, Some(3));
    assert_eq!(
        r2.headers
            .iter()
            .map(|Header(name, value)| format!("{name}: {value}"))
            .collect::<Vec<_>>(),
        ["x-every: 1", "x-every: 2", "x-every: 3"],
        "later headers replace earlier ones of the same name"
    );
}

#[test]
fn unused_prefixes_in_variables_are_ignored_but_options_must_be_used() {
    let variables = env(&[
        (
            "SYQ_S3_ENDPOINT",
            "aws=https://aws.example|b2=https://b2.example|r2=https://r2.example",
        ),
        ("SYQ_S3_PROFILE", "aws=prod|b2=backblaze"),
        ("SYQ_S3_ACCESS_KEY_ID", "r2=id|b2=other"),
        ("SYQ_S3_SECRET_ACCESS_KEY", "r2=secret"),
        ("SYQ_S3_HEADER", "b2=not a header"),
    ]);
    let resolved = resolve(&Given::default(), &["r2"], &variables).unwrap();
    assert_eq!(
        resolved.get("r2").endpoint.as_deref(),
        Some("https://r2.example")
    );
    let unused = Given {
        endpoint: vec![scoped("b2=https://b2.example")],
        ..Default::default()
    };
    let error = resolve(&unused, &["r2"], &variables)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("--s3-endpoint b2=...: this command uses no b2:// bucket"),
        "{error}"
    );
}

#[test]
fn unnamed_options_are_ambiguous_between_two_prefixes() {
    let given = Given {
        region: vec![scoped("us-east-1")],
        ..Default::default()
    };
    let variables = env(&[
        ("SYQ_S3_ACCESS_KEY_ID", "r2=id"),
        ("SYQ_S3_SECRET_ACCESS_KEY", "r2=secret"),
    ]);
    let error = resolve(&given, &["s3", "r2"], &variables)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("--s3-region without a prefix is ambiguous between s3:// and r2://"),
        "{error}"
    );
    let headers = Given {
        headers: vec![header("X-A: 1")],
        ..Default::default()
    };
    assert!(resolve(&headers, &["s3", "r2"], &variables).is_err());
    // One prefix on both sides is not ambiguous.
    assert!(resolve(&given, &["r2"], &variables).is_ok());
}

#[test]
fn conflicting_values_for_one_prefix_are_refused() {
    let given = Given {
        endpoint: vec![
            scoped("r2=https://a.example"),
            scoped("r2=https://b.example"),
        ],
        ..Default::default()
    };
    let variables = env(&[
        ("SYQ_S3_ACCESS_KEY_ID", "r2=id"),
        ("SYQ_S3_SECRET_ACCESS_KEY", "r2=secret"),
    ]);
    let error = resolve(&given, &["r2"], &variables)
        .unwrap_err()
        .to_string();
    assert!(error.contains("two different values"), "{error}");
    let repeated = Given {
        endpoint: vec![
            scoped("r2=https://a.example"),
            scoped("r2=https://a.example"),
        ],
        ..Default::default()
    };
    assert!(resolve(&repeated, &["r2"], &variables).is_ok());
    let conflicting = env(&[
        ("SYQ_S3_REGION", "r2=auto|r2=us-east-1"),
        ("SYQ_S3_ACCESS_KEY_ID", "r2=id"),
        ("SYQ_S3_SECRET_ACCESS_KEY", "r2=secret"),
    ]);
    assert!(resolve(&Given::default(), &["r2"], &conflicting).is_err());
    // Only the prefixes a command uses are checked.
    assert!(resolve(&Given::default(), &["s3"], &conflicting).is_ok());
}

#[test]
fn other_prefixes_need_their_own_credentials() {
    let error = resolve(&Given::default(), &["r2"], &env(&[]))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("r2://BUCKET names a storage service that is not configured")
            && error.contains("SYQ_S3_ACCESS_KEY_ID=r2=KEY_ID"),
        "{error}"
    );
    let endpoint_only = env(&[("SYQ_S3_ENDPOINT", "r2=https://r2.example")]);
    let error = resolve(&Given::default(), &["s3", "r2"], &endpoint_only)
        .unwrap_err()
        .to_string();
    assert!(error.contains("has settings but no credentials"), "{error}");
    let half = env(&[("SYQ_S3_ACCESS_KEY_ID", "r2=id")]);
    let error = resolve(&Given::default(), &["r2"], &half)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("SYQ_S3_SECRET_ACCESS_KEY has no secret"),
        "{error}"
    );
    let profile = Given {
        profile: vec![scoped("r2=cloudflare")],
        ..Default::default()
    };
    assert!(resolve(&profile, &["r2"], &env(&[])).is_ok());
    // s3:// uses the AWS configuration and needs nothing more.
    assert!(resolve(&Given::default(), &["s3"], &env(&[])).is_ok());
}

#[test]
fn invalid_variable_values_are_reported_for_used_prefixes() {
    let bad = env(&[
        ("SYQ_S3_ENDPOINT", "r2=ftp://example"),
        ("SYQ_S3_ACCESS_KEY_ID", "r2=id"),
        ("SYQ_S3_SECRET_ACCESS_KEY", "r2=secret"),
    ]);
    assert!(resolve(&Given::default(), &["r2"], &bad).is_err());
    assert!(resolve(&Given::default(), &["s3"], &bad).is_ok());
    let retries = env(&[("SYQ_S3_RETRIES", "500")]);
    assert!(resolve(&Given::default(), &["s3"], &retries).is_err());
    let header = env(&[("SYQ_S3_HEADER", "Authorization: x")]);
    assert!(resolve(&Given::default(), &["s3"], &header).is_err());
    // Credentials never appear in debug output.
    let credentials = Credentials {
        access_key_id: "id".into(),
        secret_access_key: "hidden-secret".into(),
        session_token: Some("hidden-token".into()),
    };
    let debug = format!("{credentials:?}");
    assert!(!debug.contains("hidden"), "{debug}");
    let credentials = Credentials {
        access_key_id: "hidden-key".into(),
        ..credentials
    };
    let debug = format!("{credentials:?}");
    assert!(!debug.contains("hidden"), "{debug}");
    // A header's value can be a secret, such as an encryption key; an error
    // names the variable and the header only.
    let secret = env(&[(
        "SYQ_S3_HEADER",
        "x-amz-server-side-encryption-customer-key: hidden-value\u{1}",
    )]);
    let error = resolve(&Given::default(), &["s3"], &secret)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("SYQ_S3_HEADER: header \"x-amz-server-side-encryption-customer-key\""),
        "{error}"
    );
    assert!(!error.contains("hidden"), "{error}");
}

#[test]
fn endpoints_reach_one_service_when_their_urls_agree() {
    for (a, b, same) in [
        (None, None, true),
        (None, Some("https://s3.amazonaws.com"), true),
        (Some("https://s3.us-west-2.amazonaws.com/"), None, true),
        (Some("https://s3-fips.us-east-1.amazonaws.com"), None, true),
        (
            Some("https://ACCOUNT.r2.cloudflarestorage.com"),
            Some("https://account.r2.cloudflarestorage.com/"),
            true,
        ),
        (
            Some("http://127.0.0.1:9000"),
            Some("http://127.0.0.1:9000/"),
            true,
        ),
        (
            Some("http://localhost.:9000"),
            Some("http://LOCALHOST:9000/"),
            true,
        ),
        (
            Some("https://minio.example./"),
            Some("https://minio.example"),
            true,
        ),
        (
            Some("https://minio.example"),
            Some("https://minio.example:443"),
            true,
        ),
        (
            Some("http://127.0.0.1:9000"),
            Some("http://127.0.0.1:9001"),
            false,
        ),
        (
            Some("https://a.r2.cloudflarestorage.com"),
            Some("https://b.r2.cloudflarestorage.com"),
            false,
        ),
        (Some("https://minio.example"), None, false),
        (
            Some("https://minio.example/one"),
            Some("https://minio.example/two"),
            false,
        ),
    ] {
        let reached = |endpoint| Reached {
            endpoint,
            region: None,
        };
        assert_eq!(same_storage(reached(a), reached(b)), same, "{a:?} {b:?}");
        assert_eq!(same_storage(reached(b), reached(a)), same, "{b:?} {a:?}");
    }
}

/// A bucket name is one bucket at every endpoint of an AWS partition, and
/// another bucket in another partition.
#[test]
fn aws_endpoints_reach_one_service_within_a_partition() {
    const REGIONAL: &str = "https://s3.us-east-1.amazonaws.com";
    const INTERFACE: &str = "https://bucket.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com";
    const CHINA: &str = "https://s3.cn-north-1.amazonaws.com.cn";
    const CHINA_INTERFACE: &str =
        "https://bucket.vpce-1a2b3c4d-5e6f.s3.cn-northwest-1.vpce.amazonaws.com.cn";
    let at = |endpoint| Reached {
        endpoint: Some(endpoint),
        region: None,
    };
    let signing = |region| Reached {
        endpoint: None,
        region: Some(region),
    };
    for (a, b, same) in [
        // A regional endpoint and a VPC interface endpoint of the partition.
        (at(REGIONAL), at(INTERFACE), true),
        (
            at("https://s3.eu-west-1.amazonaws.com"),
            at(INTERFACE),
            true,
        ),
        (
            at(REGIONAL),
            at("https://accesspoint.vpce-1a2b3c4d-5e6f.s3.us-east-1.vpce.amazonaws.com"),
            true,
        ),
        (
            at(REGIONAL),
            at("https://s3.dualstack.us-west-2.amazonaws.com"),
            true,
        ),
        (
            at(REGIONAL),
            at("https://s3-fips.us-gov-west-1.amazonaws.com"),
            false,
        ),
        (
            signing("us-gov-west-1"),
            at("https://s3-fips.us-gov-west-1.amazonaws.com"),
            true,
        ),
        (
            at("https://s3.us-gov-east-1.amazonaws.com"),
            at("https://s3-fips.us-gov-west-1.amazonaws.com"),
            true,
        ),
        (
            at("https://s3-fips-us-gov-west-1.amazonaws.com"),
            at("https://s3-fips.us-gov-west-1.amazonaws.com"),
            true,
        ),
        (
            signing("eusc-de-east-1"),
            at("https://s3.eusc-de-east-1.amazonaws.eu"),
            true,
        ),
        (
            at(REGIONAL),
            at("https://s3.eusc-de-east-1.amazonaws.eu"),
            false,
        ),
        (
            at(REGIONAL),
            at("https://s3-accelerate.amazonaws.com"),
            true,
        ),
        (
            at(REGIONAL),
            at("https://s3express-control.us-west-2.amazonaws.com"),
            true,
        ),
        (
            at("http://S3.US-EAST-1.AMAZONAWS.COM.:80/"),
            at(INTERFACE),
            true,
        ),
        // The China partition is one service too.
        (
            at(CHINA),
            at("https://s3.cn-northwest-1.amazonaws.com.cn"),
            true,
        ),
        (at(CHINA), at(CHINA_INTERFACE), true),
        (
            at(CHINA),
            at("https://s3.dualstack.cn-north-1.amazonaws.com.cn"),
            true,
        ),
        // Two partitions never share a bucket.
        (at(REGIONAL), at(CHINA), false),
        (at(INTERFACE), at(CHINA_INTERFACE), false),
        (at("https://s3.amazonaws.com"), at(CHINA), false),
        // Without an endpoint, the region names the partition.
        (signing("us-east-1"), at(INTERFACE), true),
        (signing("cn-north-1"), at(CHINA), true),
        (signing("cn-northwest-1"), at(CHINA_INTERFACE), true),
        (signing("cn-north-1"), signing("cn-northwest-1"), true),
        (signing("us-east-1"), at(CHINA), false),
        (signing("cn-north-1"), at(REGIONAL), false),
        (signing("eu-west-1"), signing("cn-north-1"), false),
        // An endpoint names the partition whatever region signs for it.
        (
            Reached {
                endpoint: Some(CHINA),
                region: Some("us-east-1"),
            },
            at(REGIONAL),
            false,
        ),
        // With neither, the client may reach any partition.
        (Reached::default(), at(CHINA), true),
        (Reached::default(), at(INTERFACE), true),
        (Reached::default(), signing("cn-north-1"), true),
        // Hosts that are not AWS S3 endpoints match as other URLs do.
        (
            at(REGIONAL),
            at("https://s3.amazonaws.com.example.org"),
            false,
        ),
        (signing("us-east-1"), at("https://minio.example"), false),
        (
            at("https://data.s3.us-east-1.amazonaws.com"),
            at(REGIONAL),
            false,
        ),
        (
            at("https://data.s3.us-east-1.amazonaws.com"),
            at("https://data.s3.us-east-1.amazonaws.com/"),
            true,
        ),
    ] {
        assert_eq!(same_storage(a, b), same, "{a:?} {b:?}");
        assert_eq!(same_storage(b, a), same, "{b:?} {a:?}");
    }
}

/// A receiving machine signs with the access keys its own variables give
/// s3://, as a command it ran itself would.
#[test]
fn default_credentials_follow_the_variables_for_s3() {
    let credentials = default_credentials(&env(&[
        ("SYQ_S3_ACCESS_KEY_ID", "r2=other|AKIADEFAULT"),
        ("SYQ_S3_SECRET_ACCESS_KEY", "r2=other|c2VjcmV0=="),
        ("SYQ_S3_SESSION_TOKEN", "s3=dG9rZW4="),
    ]))
    .unwrap()
    .unwrap();
    assert_eq!(credentials.access_key_id, "AKIADEFAULT");
    assert_eq!(credentials.secret_access_key, "c2VjcmV0==");
    assert_eq!(credentials.session_token.as_deref(), Some("dG9rZW4="));
    assert!(
        default_credentials(&env(&[("SYQ_S3_ACCESS_KEY_ID", "r2=other")]))
            .unwrap()
            .is_none()
    );
}
