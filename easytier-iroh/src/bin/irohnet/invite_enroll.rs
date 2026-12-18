//! Per-joiner approval and atomic signed-bundle persistence for `irohnet invite`.

use std::{
    net::Ipv4Addr,
    path::PathBuf,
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
}

pub(crate) async fn approve_joiner(
    ctx: &EnrollContext,
    pending: PendingJoin,
) -> anyhow::Result<ApprovalDecision> {
    let (_, disk_payload) = load_bundle_source(&ctx.bundle_path, ctx.admin_pubkey)?;
    let mem_payload = ctx
        .latest_payload
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let current_payload = if disk_payload.serial >= mem_payload.serial {
        disk_payload
    } else {
        mem_payload
    };
    let auto = ctx.auto_approve || pending.psk_matched;

    if let Some(existing) = current_payload.device_by_id(&pending.endpoint_id) {
        if !auto {
            let ok = prompt_approval(
                &format!("{} (re-deliver existing)", existing.name),
                pending.endpoint_id,
                existing.ipv4,
                &existing.tags,
                current_payload.serial,
            )
            .await?;
            if !ok {
                return Ok(ApprovalDecision::Reject {
                    reason: "admin declined re-delivery".to_owned(),
                });
            }
        }
        let admin_key = load_and_lock(&ctx.admin_key_path)?;
        let signed = SignedBundle::sign(&current_payload, admin_key.secret_key())?;
        return Ok(ApprovalDecision::Approve {
            signed_bundle: Box::new(signed),
            assigned_name: existing.name.clone(),
            assigned_ipv4: existing.ipv4,
            dns_tld: ctx.dns_tld.clone(),
        });
    }

    let assigned_name = match &ctx.fixed_name {
        Some(name) => name.clone(),
        None => {
            let trimmed = pending.requested_hostname.trim().to_ascii_lowercase();
            if validate_device_name(&trimmed).is_ok() {
                trimmed
            } else {
                sanitize_device_name(&pending.requested_hostname)?
            }
        }
    };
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
        Some(ip) => ip,
        None => next_available_ipv4(&current_payload)?,
    };
    let next_serial = current_payload.serial.saturating_add(1);

    if !auto {
        let ok = prompt_approval(
            &assigned_name,
            pending.endpoint_id,
            assigned_ipv4,
            &ctx.tags,
            next_serial,
        )
        .await?;
        if !ok {
            return Ok(ApprovalDecision::Reject {
                reason: "admin declined enrollment".to_owned(),
            });
        }
    }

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
