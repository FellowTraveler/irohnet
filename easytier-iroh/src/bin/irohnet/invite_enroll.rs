//! Per-joiner approval, cross-process enrollment lock, and atomic signed-bundle
//! persistence for `irohnet invite`.

use std::{
    fs::{File, OpenOptions},
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::Context as _;
use easytier_iroh::{
    bundle::{BundleDevice, BundlePayload, SignedBundle, validate_device_name},
    bundle_store::atomic_write,
    invite::{
        ApprovalDecision, EnrolledDevice, PendingJoin, next_available_ipv4, sanitize_device_name,
    },
    key_store::load_and_lock,
};
use iroh::PublicKey;

use crate::invite_ui::{
    BundleSourceKind, load_bundle_source, persist_signed_output, prompt_approval,
};

#[derive(Clone)]
pub(crate) struct EnrollContext {
    pub(crate) admin_key_path: PathBuf,
    pub(crate) admin_pubkey: PublicKey,
    pub(crate) bundle_path: PathBuf,
    pub(crate) bundle_out_path: PathBuf,
    pub(crate) push_bundle: Option<PathBuf>,
    pub(crate) source_kind: BundleSourceKind,
    pub(crate) in_place_signed: bool,
    pub(crate) auto_approve: bool,
    pub(crate) fixed_name: Option<String>,
    pub(crate) fixed_ip: Option<Ipv4Addr>,
    pub(crate) tags: Vec<String>,
    pub(crate) dns_tld: String,
    pub(crate) pending_toml: Arc<Mutex<Option<String>>>,
    pub(crate) latest_payload: Arc<Mutex<BundlePayload>>,
    pub(crate) active_lock: Arc<Mutex<Option<File>>>,
}

fn enroll_lock_path(bundle_path: &Path) -> PathBuf {
    let mut name = bundle_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "bundle".into());
    name.push(".enroll.lock");
    bundle_path.with_file_name(name)
}

fn acquire_enroll_lock_blocking(bundle_path: &Path, admin_key_path: &Path) -> anyhow::Result<File> {
    let primary = enroll_lock_path(bundle_path);
    let open = |p: &Path| {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(p)
    };
    let (file, lock_path) = match open(&primary) {
        Ok(f) => (f, primary),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let fallback = admin_key_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("irohnet-enroll.lock");
            let f = open(&fallback).with_context(|| {
                format!(
                    "failed to open enrollment lock {} (fallback after {} failed: {err})",
                    fallback.display(),
                    primary.display()
                )
            })?;
            (f, fallback)
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to open enrollment lock {}", primary.display()));
        }
    };
    file.lock().with_context(|| {
        format!(
            "failed to acquire exclusive lock on {}",
            lock_path.display()
        )
    })?;
    Ok(file)
}

pub(crate) fn release_enroll_lock(ctx: &EnrollContext) {
    let _ = ctx
        .active_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
}

fn load_latest_payload(ctx: &EnrollContext) -> anyhow::Result<BundlePayload> {
    let (_, disk_payload) = load_bundle_source(&ctx.bundle_path, ctx.admin_pubkey)?;
    let mem_payload = ctx
        .latest_payload
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Ok(if disk_payload.serial >= mem_payload.serial {
        disk_payload
    } else {
        mem_payload
    })
}

fn resolve_assigned_name(ctx: &EnrollContext, pending: &PendingJoin) -> anyhow::Result<String> {
    match &ctx.fixed_name {
        Some(name) => Ok(name.clone()),
        None => {
            let trimmed = pending.requested_hostname.trim().to_ascii_lowercase();
            if validate_device_name(&trimmed).is_ok() {
                Ok(trimmed)
            } else {
                sanitize_device_name(&pending.requested_hostname)
            }
        }
    }
}

pub(crate) async fn approve_joiner(
    ctx: &EnrollContext,
    pending: PendingJoin,
) -> anyhow::Result<ApprovalDecision> {
    release_enroll_lock(ctx);
    let auto = ctx.auto_approve || pending.psk_matched;

    // For interactive [y/N] approval, prompt BEFORE taking the cross-process
    // lock so a slow human prompt never stalls parallel --psk invite sessions.
    if !auto {
        let preview = load_latest_payload(ctx)?;
        let ok = if let Some(existing) = preview.device_by_id(&pending.endpoint_id) {
            prompt_approval(
                &format!("{} (re-deliver existing)", existing.name),
                pending.endpoint_id,
                existing.ipv4,
                &existing.tags,
                preview.serial,
            )
            .await?
        } else {
            let preview_name = resolve_assigned_name(ctx, &pending)?;
            if let Some(zone) = preview.delegated_zone_for_device(&preview_name) {
                return Ok(ApprovalDecision::Reject {
                    reason: format!(
                        "device name {preview_name:?} cannot be registered inside delegated DNS zone {zone:?}; retry with --name"
                    ),
                });
            }
            let preview_ip = match ctx.fixed_ip {
                Some(ip) => ip,
                None => next_available_ipv4(&preview)?,
            };
            prompt_approval(
                &preview_name,
                pending.endpoint_id,
                preview_ip,
                &ctx.tags,
                preview.serial.saturating_add(1),
            )
            .await?
        };
        if !ok {
            return Ok(ApprovalDecision::Reject {
                reason: "admin declined enrollment".to_owned(),
            });
        }
    }

    // Acquire exclusive cross-process lock BEFORE the authoritative read-modify-write
    // so parallel `irohnet invite` processes never race on serial numbers or auto-IPs.
    let bundle_path = ctx.bundle_path.clone();
    let admin_key_path = ctx.admin_key_path.clone();
    let lock_file = tokio::task::spawn_blocking(move || {
        acquire_enroll_lock_blocking(&bundle_path, &admin_key_path)
    })
    .await
    .context("enrollment lock task panicked")??;
    *ctx.active_lock.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock_file);

    let current_payload = load_latest_payload(ctx)?;

    if let Some(existing) = current_payload.device_by_id(&pending.endpoint_id) {
        let admin_key = load_and_lock(&ctx.admin_key_path)?;
        let signed = SignedBundle::sign(&current_payload, admin_key.secret_key())?;
        return Ok(ApprovalDecision::Approve {
            signed_bundle: Box::new(signed),
            assigned_name: existing.name.clone(),
            assigned_ipv4: existing.ipv4,
            dns_tld: ctx.dns_tld.clone(),
        });
    }

    let assigned_name = resolve_assigned_name(ctx, &pending)?;
    if let Some(zone) = current_payload.delegated_zone_for_device(&assigned_name) {
        return Ok(ApprovalDecision::Reject {
            reason: format!(
                "device name {assigned_name:?} cannot be registered inside delegated DNS zone {zone:?}; retry with --name"
            ),
        });
    }
    if current_payload
        .devices
        .iter()
        .any(|d| d.name == assigned_name)
    {
        return Ok(ApprovalDecision::Reject {
            reason: format!("device name {assigned_name:?} is already in use; retry with --name"),
        });
    }
    let assigned_ipv4 = match ctx.fixed_ip {
        Some(ip) => {
            if current_payload.devices.iter().any(|d| d.ipv4 == ip) {
                return Ok(ApprovalDecision::Reject {
                    reason: format!("--ip {ip} is already assigned in the latest bundle"),
                });
            }
            ip
        }
        None => next_available_ipv4(&current_payload)?,
    };
    let next_serial = current_payload.serial.saturating_add(1);

    let mut updated = current_payload;
    updated.serial = next_serial;
    updated.devices.push(BundleDevice {
        name: assigned_name.clone(),
        endpoint_id: pending.endpoint_id,
        ipv4: assigned_ipv4,
        tags: ctx.tags.clone(),
        direct_addrs: Vec::new(),
        advertise_routes: Vec::new(),
        exit_node: false,
    });
    updated.validate()?;

    if ctx.source_kind == BundleSourceKind::UnsignedToml {
        let updated_toml =
            toml::to_string_pretty(&updated).context("failed to serialize updated bundle.toml")?;
        *ctx.pending_toml.lock().unwrap_or_else(|e| e.into_inner()) = Some(updated_toml);
    }
    let admin_key = load_and_lock(&ctx.admin_key_path)?;
    let signed = SignedBundle::sign(&updated, admin_key.secret_key())?;

    Ok(ApprovalDecision::Approve {
        signed_bundle: Box::new(signed),
        assigned_name,
        assigned_ipv4,
        dns_tld: ctx.dns_tld.clone(),
    })
}

pub(crate) fn commit_enrolled_device(
    ctx: &EnrollContext,
    enrolled: &EnrolledDevice,
) -> anyhow::Result<()> {
    let result = commit_enrolled_device_inner(ctx, enrolled);
    release_enroll_lock(ctx);
    result
}

fn commit_enrolled_device_inner(
    ctx: &EnrollContext,
    enrolled: &EnrolledDevice,
) -> anyhow::Result<()> {
    if ctx.source_kind == BundleSourceKind::UnsignedToml
        && let Some(updated_toml) = ctx
            .pending_toml
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    {
        atomic_write(&ctx.bundle_path, updated_toml.as_bytes())?;
    }
    *ctx.latest_payload.lock().unwrap_or_else(|e| e.into_inner()) =
        enrolled.signed_bundle.payload().clone();
    let fallback_path = ctx
        .admin_key_path
        .parent()
        .map(|p| p.join("bundle.signed.pending"));
    let (primary_ok, pushed_ok) = persist_signed_output(
        enrolled.signed_bundle.raw_bytes(),
        &ctx.bundle_out_path,
        ctx.push_bundle.as_deref(),
        ctx.in_place_signed,
        fallback_path.as_deref(),
    )?;

    println!();
    println!("Enrolled device successfully!");
    println!("  device_name: {}", enrolled.name);
    println!("  endpoint_id: {}", enrolled.endpoint_id);
    println!("  ipv4:        {}", enrolled.ipv4);
    println!("  serial:      {}", enrolled.serial);
    if ctx.source_kind == BundleSourceKind::UnsignedToml {
        println!("  bundle_toml: {}", ctx.bundle_path.display());
    }
    if primary_ok {
        println!("  signed_out:  {}", ctx.bundle_out_path.display());
    }
    if pushed_ok && let Some(ref push_path) = ctx.push_bundle {
        println!("  pushed_to:   {}", push_path.display());
    } else if !ctx.in_place_signed && ctx.push_bundle.is_none() {
        println!(
            "  next_step:   sudo install -m 0644 {} /var/lib/irohnet/bundle.signed",
            ctx.bundle_out_path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "invite_enroll_tests.rs"]
mod tests;
