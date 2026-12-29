use super::*;

#[test]
fn validates_system_usernames_and_multi_names() {
    assert!(validate_system_username("irohnet").is_ok());
    assert!(validate_system_username("_svc-agent_1").is_ok());
    assert!(validate_system_username("").is_err());
    assert!(validate_system_username("Root").is_err());
    assert!(validate_system_username("../evil").is_err());
    assert!(validate_system_username("bad user").is_err());

    assert!(validate_multi_name("corp").is_ok());
    assert!(validate_multi_name("net-1_prod").is_ok());
    assert!(validate_multi_name("").is_err());
    assert!(validate_multi_name("a/b").is_err());
    assert!(validate_multi_name("..").is_err());
    assert!(validate_multi_name("-leading-dash").is_err());
}

#[test]
fn plans_single_and_multi_system_paths_correctly() {
    let single = plan_join_paths(None, Some(Path::new("/var/lib/irohnet")), None, None).unwrap();
    assert_eq!(single.config_dir, PathBuf::from(DEFAULT_CONFIG_DIR));
    assert_eq!(single.state_dir, PathBuf::from("/var/lib/irohnet"));
    assert_eq!(
        single.bundle_path,
        PathBuf::from("/var/lib/irohnet/bundle.signed")
    );
    assert_eq!(
        single.status_socket,
        PathBuf::from("/run/irohnet/status.sock")
    );

    let multi = plan_join_paths(
        None,
        Some(Path::new("/var/lib/meshsvc")),
        Some("corp"),
        None,
    )
    .unwrap();
    assert_eq!(
        multi.config_dir,
        PathBuf::from(DEFAULT_CONFIG_DIR).join("corp")
    );
    assert_eq!(multi.state_dir, PathBuf::from("/var/lib/meshsvc/corp"));
    assert_eq!(
        multi.bundle_path,
        PathBuf::from("/var/lib/meshsvc/corp/bundle.signed")
    );
    assert_eq!(
        multi.status_socket,
        PathBuf::from("/run/irohnet/corp/status.sock")
    );
}

#[test]
fn normalizes_placeholder_system_home_dirs_to_var_lib() {
    for bad in ["", "/", "/nonexistent", "/dev/null", "/var/empty"] {
        assert_eq!(
            normalize_system_home("irohnet", PathBuf::from(bad)),
            PathBuf::from("/var/lib/irohnet")
        );
    }
    assert_eq!(
        normalize_system_home("svc", PathBuf::from("/var/lib/custom-svc")),
        PathBuf::from("/var/lib/custom-svc")
    );
}

#[cfg(unix)]
#[test]
fn nofollow_permissions_and_ancestor_checks_reject_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("victim.txt");
    std::fs::write(&target, b"keep").unwrap();
    let link = dir.path().join("bundle.signed");
    symlink(&target, &link).unwrap();

    assert!(reject_symlink_ancestors(dir.path(), &link).is_err());
    // SAFETY: POSIX `geteuid`/`getegid` have no preconditions.
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    assert!(set_owner_mode_nofollow(&link, uid, gid, 0o640, false).is_err());
    assert!(set_owner_mode_nofollow(&target, uid, gid, 0o640, false).is_ok());
}
