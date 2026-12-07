//! Enrollments with a signing threshold: their records, how older builds
//! see them, and their receivers.
use super::*;

/// A key made from `seed`, so a fixture's text is the same every run.
fn seeded(seed: u8) -> PrivateKey {
    PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap()
}

fn trusted(key: &PrivateKey) -> delegation::TrustedSigner {
    delegation::TrustedSigner::new(key.public_key(), None, None).unwrap()
}

fn openssh(key: &PrivateKey) -> String {
    key.public_key().to_openssh().unwrap()
}

/// How syq 0.11.0 writes [`EnrollmentId::test_v4`]`(5)`.
const RELEASED_ID: &str = "[0,0,0,0,0,0,64,0,128,0,0,0,0,0,0,5]";

/// `config.json` exactly as syq 0.11.0 writes it for an enrollment, which
/// knows no threshold.
fn released_state() -> String {
    format!(
        concat!(
            r#"{{"version":7,"id":{id},"target_login":"backup","generation":3,"#,
            r#""release":"v0.11.0","#,
            r#""receiver_path":"/home/backup/.local/lib/syq/v0.11.0/linux-x86_64/syq","#,
            r#""entry_public_key":"{entry}","signer":{{"public_key":"{login}"}},"#,
            r#""record_since":1900000000}}"#
        ),
        id = RELEASED_ID,
        entry = openssh(&seeded(1)),
        login = openssh(&seeded(2)),
    )
}

/// How syq 0.11.0 reads `config.json` (`restricted::install`): any fields
/// it does not know are kept aside, and any version but 7 is refused.
fn released_build_reads(encoded: &[u8]) -> Result<()> {
    #[derive(Deserialize)]
    struct Released {
        version: u16,
        #[serde(flatten)]
        _rest: serde_json::Map<String, serde_json::Value>,
    }
    let state: Released = serde_json::from_slice(encoded)?;
    if state.version != 7 {
        bail!("the enrollment's state is from another syq version");
    }
    Ok(())
}

fn write_state(state: &Path, contents: &[u8]) {
    fs::create_dir_all(state).unwrap();
    fs::set_permissions(state, fs::Permissions::from_mode(0o700)).unwrap();
    let path = state.join("config.json");
    let _ = fs::remove_file(&path);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    std::io::Write::write_all(&mut file, contents).unwrap();
}

#[test]
fn a_released_enrollment_reads_as_one_key_and_is_rewritten_byte_for_byte() {
    let temporary = crate::test_support::tempdir().unwrap();
    let state = temporary.path().join("state");
    let released = released_state();
    write_state(&state, released.as_bytes());

    let config = read_receiver_config(&state).unwrap().unwrap();
    assert_eq!(config.id, EnrollmentId::test_v4(5));
    assert!(config.threshold.is_none());
    assert!(config.unknown.is_empty(), "{:?}", config.unknown);
    let policy = config.signer_policy().unwrap();
    assert!(!policy.is_threshold());
    assert_eq!((policy.required(), policy.trusted()), (1, 1));
    // This build writes it back as 0.11.0 wrote it, so 0.11.0 reads it as
    // before.
    assert_eq!(serde_json::to_string(&config).unwrap(), released);
    released_build_reads(released.as_bytes()).unwrap();

    // The enrolling machine's record, as 0.11.0 writes it, likewise.
    let local = format!(
        concat!(
            r#"{{"version":7,"id":{id},"host":"host-b","port":null,"target_login":"backup","#,
            r#""remote_home":"/home/backup","generation":3,"release":"v0.11.0","#,
            r#""receiver_path":"/home/backup/.local/lib/syq/v0.11.0/linux-x86_64/syq","#,
            r#""results_public_key":"{results}","signer":{{"public_key":"{login}"}}}}"#
        ),
        id = RELEASED_ID,
        results = openssh(&seeded(3)),
        login = openssh(&seeded(2)),
    );
    let record: LocalEnrollment = serde_json::from_str(&local).unwrap();
    assert!(record.threshold.is_none());
    assert!(!record.signer_policy().unwrap().is_threshold());
    assert_eq!(serde_json::to_string(&record).unwrap(), local);
}

#[test]
fn a_threshold_is_only_in_state_that_released_builds_refuse() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let (login, second, third) = (seeded(10), seeded(11), seeded(12));
    let two_of_three = delegation::Threshold {
        co_signers: vec![trusted(&second), trusted(&third)],
        required_signers: 2,
    };
    let mut request = install_request(&account, id, &entry, &login, false);
    request.threshold = Some(two_of_three.clone());
    assert_eq!(
        installed(install_for_account(&request, &account, home).unwrap()),
        (1, true)
    );
    let state = enrollment_state(home, id);
    let written = fs::read(state.join("config.json")).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&written).unwrap();
    assert_eq!(value["version"], 8);
    assert_eq!(value["threshold"]["required_signers"], 2);
    // Released builds refuse it, rather than read it as an enrollment that
    // the login key alone signs for.
    let refused = released_build_reads(&written).unwrap_err();
    assert!(refused.to_string().contains("another syq version"));
    let config = read_receiver_config(&state).unwrap().unwrap();
    assert_eq!(config.threshold, Some(two_of_three.clone()));
    let policy = config.signer_policy().unwrap();
    assert_eq!((policy.required(), policy.trusted()), (2, 3));

    // State whose version does not match whether it has a threshold is
    // refused either way.
    let mut downgraded = value.clone();
    downgraded["version"] = 7.into();
    write_state(&state, &serde_json::to_vec(&downgraded).unwrap());
    assert!(read_receiver_config(&state).is_err());
    let mut bare = value.clone();
    bare.as_object_mut().unwrap().remove("threshold");
    write_state(&state, &serde_json::to_vec(&bare).unwrap());
    assert!(read_receiver_config(&state).is_err());
    write_state(&state, &written);

    // A refresh can change the threshold or remove it without a new
    // generation: signatures bind the policy they were made under.
    let mut refresh = install_request(&account, id, &entry, &login, true);
    refresh.threshold = Some(delegation::Threshold {
        required_signers: 3,
        ..two_of_three.clone()
    });
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (1, true)
    );
    let config = read_receiver_config(&state).unwrap().unwrap();
    assert_eq!(config.signer_policy().unwrap().required(), 3);
    refresh.threshold = None;
    assert_eq!(
        installed(install_for_account(&refresh, &account, home).unwrap()),
        (1, true)
    );
    let written = fs::read(state.join("config.json")).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&written).unwrap();
    assert_eq!(value["version"], 7);
    assert!(value.get("threshold").is_none());
    released_build_reads(&written).unwrap();

    // A threshold the keys cannot meet, or one that lists the login key or
    // the entry key again, is refused before anything changes.
    let before = fs::read(state.join("config.json")).unwrap();
    for (index, threshold) in [
        delegation::Threshold {
            co_signers: vec![trusted(&second)],
            required_signers: 3,
        },
        delegation::Threshold {
            co_signers: vec![trusted(&second)],
            required_signers: 0,
        },
        delegation::Threshold {
            co_signers: vec![trusted(&login), trusted(&second)],
            required_signers: 2,
        },
        delegation::Threshold {
            co_signers: vec![trusted(&entry), trusted(&second)],
            required_signers: 2,
        },
    ]
    .into_iter()
    .enumerate()
    {
        refresh.threshold = Some(threshold);
        let response = install_for_account(&refresh, &account, home).unwrap();
        assert!(
            matches!(response, InstallResponse::Refused { .. }),
            "{index}: {response:?}"
        );
        assert_eq!(
            fs::read(state.join("config.json")).unwrap(),
            before,
            "{index}"
        );
    }
}

#[test]
fn a_threshold_receiver_runs_a_copy_only_with_enough_of_its_keys() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let (login, second, third) = (seeded(20), seeded(21), seeded(22));
    let mut request = install_request(&account, id, &entry, &login, false);
    request.threshold = Some(delegation::Threshold {
        co_signers: vec![trusted(&second), trusted(&third)],
        required_signers: 2,
    });
    install_for_account(&request, &account, home).unwrap();
    let state = enrollment_state(home, id);
    let config = read_receiver_config(&state).unwrap().unwrap();
    let digest = config.signer_policy().unwrap().digest().unwrap();
    let signed_by = |directive: &crate::directive::Directive, keys: &[&PrivateKey]| {
        crate::directive::sign_threshold(directive, &digest, |message| {
            keys.iter()
                .map(|key| {
                    keys::LoginSigner::File(Box::new((*key).clone()))
                        .sign(crate::directive::THRESHOLD_NAMESPACE, message)
                })
                .collect()
        })
        .unwrap()
    };
    let receiver = (config.generation, config.release.as_str());

    // The login key alone, as a one-key enrollment signs, or twice over.
    let directive = test_directive(id, config.generation, &account);
    let alone = sign_test_directive(&directive, &login, crate::directive::NAMESPACE);
    assert!(verify(&state, &config, receiver, &alone, home).is_err());
    assert!(verify(
        &state,
        &config,
        receiver,
        &signed_by(&directive, &[&login, &login]),
        home
    )
    .is_err());
    // Two of its keys, neither of them the login key.
    let (_, verified) = verify(
        &state,
        &config,
        receiver,
        &signed_by(&directive, &[&third, &second]),
        home,
    )
    .unwrap();
    assert_eq!(
        verified.signers,
        [trusted(&third), trusted(&second)].map(|signer| signer.fingerprint().unwrap())
    );
}

#[test]
fn enrolling_machines_read_their_threshold_records() {
    let temporary = crate::test_support::tempdir().unwrap();
    let base = temporary.path();
    fs::set_permissions(base, fs::Permissions::from_mode(0o700)).unwrap();
    let id = EnrollmentId::random();
    let directory = base.join(id.to_string());
    ensure_directory(&directory, 0o700).unwrap();
    store_entry_key(&directory, &generate_test_key("entry").unwrap()).unwrap();
    let mut record = local_record(id, "host-b", None);
    record.version = THRESHOLD_CONFIG_VERSION;
    record.threshold = Some(delegation::Threshold {
        co_signers: vec![trusted(&seeded(30))],
        required_signers: 2,
    });
    complete_local_enrollment(&directory, &record).unwrap();
    let records = load_enrollment_records_in(base).unwrap();
    let [(active, _)] = &records.active[..] else {
        panic!("{:?}", records.unusable);
    };
    assert_eq!(active.threshold, record.threshold);
    assert_eq!(active.signer_policy().unwrap().required(), 2);

    // A version neither kind of record has is still unusable.
    let mut future = serde_json::to_value(&record).unwrap();
    future["version"] = 9.into();
    atomic_write(
        &directory,
        ENROLLMENT_FILE,
        &serde_json::to_vec(&future).unwrap(),
        0o600,
    )
    .unwrap();
    let records = load_enrollment_records_in(base).unwrap();
    let [unusable] = &records.unusable[..] else {
        panic!("{:?}", records.active);
    };
    assert!(
        unusable.explain().contains("version 9"),
        "{}",
        unusable.explain()
    );
}
