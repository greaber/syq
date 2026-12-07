//! A receiver's use of the account's audit log: the copies it admits and
//! refuses, and refusing copies when the log cannot record them.
use super::*;
use crate::audit_log::{AuditLog, Wait};

/// The entries of the log in `directory`, as JSON.
fn entries(directory: &Path) -> Vec<serde_json::Value> {
    let contents = fs::read(directory.join("receiver.log")).unwrap();
    crate::audit_log::verify(&contents[..], None).unwrap();
    contents
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect()
}

#[test]
fn a_receiver_records_its_decisions_and_refuses_what_it_cannot_record() {
    let (account, home) = enrollment_home();
    let home = home.path();
    let id = EnrollmentId::random();
    let entry = generate_test_key("entry").unwrap();
    let login = generate_test_key("login").unwrap();
    install_for_account(
        &install_request(&account, id, &entry, &login, false),
        &account,
        home,
    )
    .unwrap();
    let state = enrollment_state(home, id);
    let config = read_receiver_config(&state).unwrap().unwrap();
    let receiver = (config.generation, config.release.as_str());
    let name = id.to_string();
    let names = (name.as_str(), account.as_str(), "192.0.2.1 50000");

    // Off until the account makes its directory, inside the enrollment
    // state that every receiver refuses to write.
    assert!(AuditLog::open(home).unwrap().is_none());
    let directory = crate::audit_log::DIRECTORY
        .iter()
        .fold(home.to_path_buf(), |path, part| path.join(part));
    assert!(directory.starts_with(enrollment_state(home, id).parent().unwrap()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();

    // A copy that verified, recorded before it starts.
    let directive = test_directive(id, config.generation, &account);
    let signed = sign_test_directive(&directive, &login, crate::directive::NAMESPACE);
    let (rules, verified) = verify(&state, &config, receiver, &signed, home).unwrap();
    let log = AuditLog::open(home).unwrap().unwrap();
    Audit { log: &log, names }
        .allowed(
            &config,
            &verified,
            ("destination", Some(&rules.copy.destination)),
        )
        .unwrap();
    // A copy refused, with its slot: the refusal is recorded and returned
    // as it was.
    let error = record_refusal(
        anyhow!("the signature does not verify"),
        Some(Some(log)),
        Some(None),
        home,
        names,
    );
    assert_eq!(format!("{error:#}"), "the signature does not verify");
    let [allowed, refused] = &entries(&directory)[..] else {
        panic!("{:?}", entries(&directory));
    };
    let fingerprint = delegation::TrustedSigner::new(login.public_key(), None, None)
        .unwrap()
        .fingerprint()
        .unwrap();
    let event = &allowed["event"];
    assert_eq!(event["outcome"], "allowed");
    assert_eq!(event["enrollment"], name.as_str());
    assert_eq!(event["role"], "destination");
    assert_eq!(event["request_id"], verified.request_id.hex());
    assert_eq!(
        event["destination"],
        serde_json::json!({"encoding": "utf-8", "value": "/backup"})
    );
    assert_eq!(event["signers"], serde_json::json!([fingerprint]));
    assert_eq!(
        (&event["required_signers"], &event["trusted_signers"]),
        (&1.into(), &1.into())
    );
    assert_eq!(refused["event"]["outcome"], "refused");
    assert_eq!(refused["event"]["reason"], "the signature does not verify");

    // Refused before taking a slot, because every slot was taken or for
    // another reason, while another receiver writes the log: not waited
    // for, and not recorded.
    let path = directory.join("receiver.log");
    let holder =
        crate::lock_file::LockFile::adopt(fs::OpenOptions::new().read(true).open(&path).unwrap());
    holder.exclusive().unwrap();
    let error = record_refusal(
        SessionsFull("32 other connections are starting copies".into()).into(),
        None,
        None,
        home,
        names,
    );
    assert!(is_sessions_full(&error));
    assert!(
        format!("{error:#}").contains("not recorded in the audit log"),
        "{error:#}"
    );
    let error = record_refusal(
        anyhow!("record the session's slot: No space left on device"),
        None,
        None,
        home,
        names,
    );
    assert!(
        format!("{error:#}").contains("not recorded in the audit log"),
        "{error:#}"
    );
    drop(holder);
    assert_eq!(entries(&directory).len(), 2);

    // A directory others can read: the log is not opened, which refuses
    // the copy before its directive is used, and the refusal says why.
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    let error = AuditLog::open(home).err().unwrap();
    assert!(
        format!("{error:#}").contains("receiver audit directory"),
        "{error:#}"
    );
    let error = record_refusal(error, None, Some(None), home, names);
    assert!(
        format!("{error:#}").contains("receiver audit directory"),
        "{error:#}"
    );
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(entries(&directory).len(), 2);

    // A directory the account cannot write, for an account the kernel
    // holds to its permissions: the copy that verified does not start.
    if unsafe { libc::geteuid() } != 0 {
        fs::remove_file(&path).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o500)).unwrap();
        let directive = test_directive(id, config.generation, &account);
        let signed = sign_test_directive(&directive, &login, crate::directive::NAMESPACE);
        let (_, verified) = verify(&state, &config, receiver, &signed, home).unwrap();
        let log = AuditLog::open(home).unwrap().unwrap();
        let result = Audit { log: &log, names }.allowed(&config, &verified, ("source", None));
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let error = result.unwrap_err();
        assert!(
            format!("{error:#}").contains("record the copy in the audit log"),
            "{error:#}"
        );
        assert!(!path.exists());
    }
    // `Wait` decides only whether to wait for the log.
    let log = AuditLog::open(home).unwrap().unwrap();
    assert!(log
        .append(
            &crate::audit_log::Event::refused(names, "again"),
            Wait::Never
        )
        .unwrap());
}
