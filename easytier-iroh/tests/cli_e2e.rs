//! End-to-end CLI subprocess tests and deterministic adversarial parser stress tests.

use std::{fs, process::Command};

use easytier_iroh::{
    bundle::{BundleStore, SignedBundle},
    dns::{DnsCatalog, handle_dns_query},
    framing::decode_zc_packet,
    guard::parse_ipv4_packet,
    invite::{InviteToken, sanitize_device_name},
};
use iroh::SecretKey;

fn irohnet_bin() -> &'static str {
    env!("CARGO_BIN_EXE_irohnet")
}

#[test]
fn cli_init_info_bundle_dns_status_and_join_error_paths() {
    let dir = tempfile::tempdir().unwrap();
    let admin_key = dir.path().join("admin.key");
    let dev_key = dir.path().join("device.key");
    let bundle_toml = dir.path().join("bundle.toml");
    let bundle_signed = dir.path().join("bundle.signed");
    let node_toml = dir.path().join("node.toml");

    // 1. `irohnet bundle keygen`
    let out = Command::new(irohnet_bin())
        .args(["bundle", "keygen", "--out"])
        .arg(&admin_key)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let admin_pub = fs::read_to_string(dir.path().join("admin.pub"))
        .unwrap()
        .trim()
        .to_owned();

    // 2. `irohnet init` + `irohnet info --key`
    let out = Command::new(irohnet_bin())
        .args(["init", "--key"])
        .arg(&dev_key)
        .output()
        .unwrap();
    assert!(out.status.success());
    let dev_pub = fs::read_to_string(dir.path().join("device.pub"))
        .unwrap()
        .trim()
        .to_owned();

    let out = Command::new(irohnet_bin())
        .args(["info", "--key"])
        .arg(&dev_key)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains(&dev_pub));

    // 3. `irohnet bundle sign` + `verify` + `show` + tamper rejection
    fs::write(
        &bundle_toml,
        format!(
            r#"
version = 1
serial = 1
network_name = "cli-test"
subnet = "10.77.0.0/16"
relay_urls = []

[[devices]]
name = "node-a"
endpoint_id = "{dev_pub}"
ipv4 = "10.77.0.1"
tags = ["workstations"]
"#
        ),
    )
    .unwrap();

    let out = Command::new(irohnet_bin())
        .args(["bundle", "sign", "--admin-key"])
        .arg(&admin_key)
        .arg("--in")
        .arg(&bundle_toml)
        .arg("--out")
        .arg(&bundle_signed)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(irohnet_bin())
        .args(["bundle", "verify", "--admin-pubkey", &admin_pub, "--in"])
        .arg(&bundle_signed)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("VERIFIED"));

    let out = Command::new(irohnet_bin())
        .args(["bundle", "show", "--in"])
        .arg(&bundle_signed)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("node-a"));

    // Tampered bundle must fail `bundle verify`.
    let tampered = dir.path().join("tampered.signed");
    let raw = fs::read_to_string(&bundle_signed).unwrap();
    fs::write(&tampered, raw.replace("10.77.0.1", "10.77.0.9")).unwrap();
    let out = Command::new(irohnet_bin())
        .args(["bundle", "verify", "--admin-pubkey", &admin_pub, "--in"])
        .arg(&tampered)
        .output()
        .unwrap();
    assert!(!out.status.success(), "tampered bundle must fail verify");

    // 4. `irohnet info --config` must succeed AND remain strictly read-only (no `.serial` created).
    fs::write(
        &node_toml,
        format!(
            r#"
key_path = {dev_key:?}
admin_pubkey = "{admin_pub}"
bundle_path = {bundle_signed:?}
dns_listen_addr = "127.0.0.1:10053"
dns_tld = "mesh"
"#,
            dev_key = dev_key.display().to_string(),
            bundle_signed = bundle_signed.display().to_string(),
        ),
    )
    .unwrap();
    let out = Command::new(irohnet_bin())
        .args(["info", "--config"])
        .arg(&node_toml)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "info --config failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("signed-bundle (serial 1)"));
    assert!(
        !BundleStore::default_serial_state_path(&bundle_signed).exists(),
        "`irohnet info` must not create or modify `.serial`"
    );

    // 5. `irohnet dns resolver-config` valid + rejects port 0 + rejects non-loopback
    let out = Command::new(irohnet_bin())
        .args(["dns", "resolver-config", "--config"])
        .arg(&node_toml)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("nameserver 127.0.0.1"));
    assert!(stdout.contains("port 10053"));
    assert!(stdout.contains("chmod 0644"));

    // Omitting `dns_tld` in node.toml defaults to `network_name` ("cli-test") from bundle.signed.
    let node_default_tld = dir.path().join("node-default-tld.toml");
    fs::write(
        &node_default_tld,
        format!(
            r#"
key_path = {dev_key:?}
admin_pubkey = "{admin_pub}"
bundle_path = {bundle_signed:?}
dns_listen_addr = "127.0.0.1:10053"
"#,
            dev_key = dev_key.display().to_string(),
            bundle_signed = bundle_signed.display().to_string(),
        ),
    )
    .unwrap();
    let out = Command::new(irohnet_bin())
        .args(["dns", "resolver-config", "--config"])
        .arg(&node_default_tld)
        .output()
        .unwrap();
    assert!(out.status.success());
    let default_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        default_stdout.contains("/etc/resolver/cli-test"),
        "expected default dns_tld 'cli-test' from bundle network_name, got: {default_stdout}"
    );

    let out = Command::new(irohnet_bin())
        .args(["dns", "resolver-config", "--listen", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "port 0 must be rejected");

    let out = Command::new(irohnet_bin())
        .args(["dns", "resolver-config", "--listen", "0.0.0.0:10053"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "non-loopback must be rejected");

    // 6. `irohnet status` on missing socket fails cleanly
    let out = Command::new(irohnet_bin())
        .args(["status", "--socket"])
        .arg(dir.path().join("missing.sock"))
        .output()
        .unwrap();
    assert!(!out.status.success());

    // 7. `irohnet join` exposes `--dev-name`, rejects invalid `--dev-name`, and rejects malformed links
    let out = Command::new(irohnet_bin())
        .args(["join", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("--dev-name"));

    let out = Command::new(irohnet_bin())
        .args(["join", "--dev-name", "", "https://not-an-invite"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("dev_name"));

    let out = Command::new(irohnet_bin())
        .args(["join", "https://not-an-invite", "--out-dir"])
        .arg(dir.path().join("join-out"))
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn cli_encrypted_admin_key_keygen_migrate_and_sign_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let pass_file = dir.path().join("pass.txt");
    let wrong_file = dir.path().join("wrong.txt");
    fs::write(&pass_file, "super-secret-admin-passphrase\n").unwrap();
    fs::write(&wrong_file, "wrong-admin-passphrase-1234\n").unwrap();

    let run = |args: &[&str]| {
        Command::new(irohnet_bin())
            .args(args)
            .env_remove("IROHNET_ADMIN_KEY_PASSPHRASE")
            .output()
            .unwrap()
    };
    let (pass_s, wrong_s) = (pass_file.to_str().unwrap(), wrong_file.to_str().unwrap());

    // 1. Fresh encrypted keygen + bundle sign/verify.
    let enc_key = dir.path().join("admin-enc.key");
    let enc_s = enc_key.to_str().unwrap();
    let out = run(&[
        "bundle",
        "keygen",
        "--out",
        enc_s,
        "--encrypt",
        "--passphrase-file",
        pass_s,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("encrypted:    yes"));
    let enc_pub = fs::read_to_string(dir.path().join("admin-enc.pub"))
        .unwrap()
        .trim()
        .to_owned();

    let dev_key = dir.path().join("dev.key");
    assert!(
        run(&["init", "--key", dev_key.to_str().unwrap()])
            .status
            .success()
    );
    let dev_id = fs::read_to_string(dir.path().join("dev.pub"))
        .unwrap()
        .trim()
        .to_owned();

    let bundle_toml = dir.path().join("bundle.toml");
    let toml_s = bundle_toml.to_str().unwrap();
    fs::write(
        &bundle_toml,
        format!(
            "version = 1\nserial = 1\nnetwork_name = \"enctest\"\nsubnet = \"10.88.0.0/16\"\nrelay_urls = []\n\n\
             [[devices]]\nname = \"dev1\"\nendpoint_id = \"{dev_id}\"\nipv4 = \"10.88.0.1\"\ntags = [\"member\"]\n\n\
             [[policy.rules]]\nsrc = [\"tag:member\"]\ndst = [\"tag:member\"]\nproto = \"any\"\nports = [\"*\"]\n"
        ),
    )
    .unwrap();
    let signed1 = dir.path().join("bundle.signed");
    let s1 = signed1.to_str().unwrap();

    // Missing or wrong passphrase must fail closed; correct passphrase succeeds.
    assert!(
        !run(&[
            "bundle",
            "sign",
            "--admin-key",
            enc_s,
            "--in",
            toml_s,
            "--out",
            s1
        ])
        .status
        .success()
    );
    assert!(
        !run(&[
            "bundle",
            "sign",
            "--admin-key",
            enc_s,
            "--passphrase-file",
            wrong_s,
            "--in",
            toml_s,
            "--out",
            s1
        ])
        .status
        .success()
    );
    let ok = run(&[
        "bundle",
        "sign",
        "--admin-key",
        enc_s,
        "--passphrase-file",
        pass_s,
        "--in",
        toml_s,
        "--out",
        s1,
    ]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(
        run(&["bundle", "verify", "--admin-pubkey", &enc_pub, "--in", s1])
            .status
            .success()
    );

    // 2. Migrate an existing raw admin.key in place via `bundle encrypt-key`.
    let raw_key = dir.path().join("admin-raw.key");
    let raw_s = raw_key.to_str().unwrap();
    assert!(run(&["bundle", "keygen", "--out", raw_s]).status.success());
    let raw_pub = fs::read_to_string(dir.path().join("admin-raw.pub"))
        .unwrap()
        .trim()
        .to_owned();
    let mig = run(&[
        "bundle",
        "encrypt-key",
        "--admin-key",
        raw_s,
        "--passphrase-file",
        pass_s,
    ]);
    assert!(
        mig.status.success(),
        "{}",
        String::from_utf8_lossy(&mig.stderr)
    );
    assert!(
        !run(&[
            "bundle",
            "encrypt-key",
            "--admin-key",
            raw_s,
            "--passphrase-file",
            pass_s
        ])
        .status
        .success()
    );
    let signed2 = dir.path().join("bundle2.signed");
    let s2 = signed2.to_str().unwrap();
    assert!(
        run(&[
            "bundle",
            "sign",
            "--admin-key",
            raw_s,
            "--passphrase-file",
            pass_s,
            "--in",
            toml_s,
            "--out",
            s2
        ])
        .status
        .success()
    );
    assert!(
        run(&["bundle", "verify", "--admin-pubkey", &raw_pub, "--in", s2])
            .status
            .success()
    );
}

#[test]
fn adversarial_parsers_never_panic_under_5000_mutated_inputs() {
    let admin = SecretKey::generate().public();
    let catalog = DnsCatalog::from_entries([("mac-arm".to_owned(), "10.77.0.1".parse().unwrap())]);

    // Deterministic xorshift64* PRNG so CI runs are 100% reproducible.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u64 = || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };

    for i in 0..5000usize {
        let len = (next_u64() as usize) % 256;
        let mut buf = vec![0u8; len];
        for chunk in buf.chunks_mut(8) {
            let v = next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        // Bias some inputs toward valid prefixes to reach deep parser branches.
        if i % 5 == 0 && buf.len() >= 20 {
            let total_len = buf.len() as u16;
            buf[0] = 0x45;
            buf[2..4].copy_from_slice(&total_len.to_be_bytes());
        }

        let _ = decode_zc_packet(bytes::Bytes::copy_from_slice(&buf));
        let _ = parse_ipv4_packet(&buf);
        let _ = handle_dns_query(&buf, "mesh", &catalog);
        let _ = SignedBundle::verify_bytes(&buf, &admin);
        if let Ok(s) = std::str::from_utf8(&buf) {
            let _ = InviteToken::decode_uri(s);
            let _ = sanitize_device_name(s);
        } else {
            let prefixed = format!(
                "irohnet://invite/{}",
                buf.iter()
                    .take(64)
                    .map(|b| (b'A' + (b % 26)) as char)
                    .collect::<String>()
            );
            let _ = InviteToken::decode_uri(&prefixed);
        }
    }
}
