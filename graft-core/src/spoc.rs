//! Deterministic Single Point of Control (SPOC) authority check (EN ISO 10218-1/-2:2025).
//!
//! Pure, fail-closed authority evaluation preventing `ai_planner`, `mcp_client`, `ros2_node`,
//! or `ros2_bridge` requesters from running whenever a higher-priority local controller
//! (`teach_pendant`, `safety_plc`, or `local_operator`) holds exclusive control.
//!
//! Claims 0 PL/SIL credit; does not replace a physical mode selector key switch or safety PLC
//! hardware SPOC interlock.

pub const SPOC_DISCLAIMER: &str = "Deterministic software SPOC check claiming 0 PL/SIL credit. It does not replace a physical ISO 10218 mode selector switch or certified safety PLC SPOC interlock.";

pub const EXCLUSIVE_HARDWARE_HOLDERS: &[&str] = &["teach_pendant", "safety_plc", "local_operator"];

pub const VALID_SPOC_ACTORS: &[&str] = &[
    "teach_pendant",
    "safety_plc",
    "local_operator",
    "ai_planner",
    "mcp_client",
    "ros2_node",
    "ros2_bridge",
];

#[derive(Debug, Clone, PartialEq)]
pub struct SpocAuthorityVerdict {
    pub allowed: bool,
    pub active_holder: Option<String>,
    pub requester: String,
    pub reason: String,
    pub zero_pl_sil_credit: bool,
    pub disclaimer: &'static str,
}

fn is_valid_actor(s: &str) -> bool {
    VALID_SPOC_ACTORS.contains(&s)
}

fn is_exclusive_hardware_holder(s: &str) -> bool {
    EXCLUSIVE_HARDWARE_HOLDERS.contains(&s)
}

/// Evaluate SPOC authority deterministically (fail-closed on unknown actors or exclusive lock).
pub fn check_spoc_authority(
    active_holder: Option<&str>,
    requester: &str,
) -> SpocAuthorityVerdict {
    let norm_req = requester.trim().to_ascii_lowercase();
    let norm_holder = active_holder
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "none" && s != "released");

    if norm_req.is_empty() || !is_valid_actor(&norm_req) {
        return SpocAuthorityVerdict {
            allowed: false,
            active_holder: norm_holder,
            requester: norm_req.clone(),
            reason: format!(
                "UNKNOWN_SPOC_REQUESTER: '{norm_req}' is not a recognized SPOC actor (fail-closed)"
            ),
            zero_pl_sil_credit: true,
            disclaimer: SPOC_DISCLAIMER,
        };
    }

    let Some(holder) = norm_holder else {
        return SpocAuthorityVerdict {
            allowed: true,
            active_holder: None,
            requester: norm_req,
            reason: "No exclusive SPOC lease active".into(),
            zero_pl_sil_credit: true,
            disclaimer: SPOC_DISCLAIMER,
        };
    };

    if !is_valid_actor(&holder) {
        return SpocAuthorityVerdict {
            allowed: false,
            active_holder: Some(holder.clone()),
            requester: norm_req,
            reason: format!(
                "UNKNOWN_SPOC_HOLDER: '{holder}' is not a recognized SPOC holder (fail-closed)"
            ),
            zero_pl_sil_credit: true,
            disclaimer: SPOC_DISCLAIMER,
        };
    }

    if is_exclusive_hardware_holder(&holder) && norm_req != holder {
        return SpocAuthorityVerdict {
            allowed: false,
            active_holder: Some(holder.clone()),
            requester: norm_req.clone(),
            reason: format!(
                "SPOC_EXCLUSIVE_LOCK: '{holder}' holds exclusive Single Point of Control authority; '{norm_req}' denied until released"
            ),
            zero_pl_sil_credit: true,
            disclaimer: SPOC_DISCLAIMER,
        };
    }

    if holder != norm_req {
        return SpocAuthorityVerdict {
            allowed: false,
            active_holder: Some(holder.clone()),
            requester: norm_req.clone(),
            reason: format!(
                "SPOC_CONFLICT: '{holder}' holds active control lease; '{norm_req}' denied"
            ),
            zero_pl_sil_credit: true,
            disclaimer: SPOC_DISCLAIMER,
        };
    }

    SpocAuthorityVerdict {
        allowed: true,
        active_holder: Some(holder.clone()),
        requester: norm_req,
        reason: format!("SPOC authority held by '{holder}'"),
        zero_pl_sil_credit: true,
        disclaimer: SPOC_DISCLAIMER,
    }
}

// ---------------------------------------------------------------------------
// P3 Segment SPOC with RBAC (Python <-> Rust Parity, 0 PL/SIL)
// ---------------------------------------------------------------------------

pub const SEGMENT_SPOC_DISCLAIMER: &str = "Deterministic software Segment SPOC check claiming 0 PL/SIL credit. It does not replace a physical ISO 10218 mode selector switch, hardware safety PLC interlock, or hardwired ISO 13850 E-stop.";

pub const VALID_RBAC_ROLES: &[&str] = &[
    "viewer",
    "teleoperator",
    "commissioning_admin",
    "safety_officer",
];

pub const VALID_SEGMENT_ACTIONS: &[&str] = &[
    "observe",
    "hold",
    "propose",
    "actuate",
    "commission",
    "preempt",
    "handoff",
    "safety_lockout",
];

pub const NON_HUMAN_ACTORS: &[&str] = &[
    "ai_planner",
    "mcp_client",
    "ros2_node",
    "ros2_bridge",
    "llm_agent",
    "autonomous_agent",
    "ai",
    "mcp",
];

const NON_HUMAN_PREFIXES: &[&str] = &["ai:", "mcp:", "agent:", "llm:", "bot:", "ros2:"];

#[derive(Debug, Clone, PartialEq)]
pub struct SegmentSpocVerdict {
    pub allowed: bool,
    pub code: String,
    pub reason: String,
    pub requester_principal: String,
    pub requester_role: String,
    pub target_scope: String,
    pub action: String,
    pub active_principal: Option<String>,
    pub active_role: Option<String>,
    pub active_scope: Option<String>,
    pub zero_pl_sil_credit: bool,
    pub disclaimer: &'static str,
}

pub fn rbac_role_rank(role: &str) -> Option<u8> {
    match role {
        "viewer" => Some(10),
        "teleoperator" => Some(20),
        "commissioning_admin" => Some(30),
        "safety_officer" => Some(40),
        _ => None,
    }
}

pub fn rbac_role_allows_action(role: &str, action: &str) -> bool {
    match role {
        "viewer" => matches!(action, "observe" | "hold"),
        "teleoperator" => matches!(action, "observe" | "hold" | "propose" | "actuate" | "handoff"),
        "commissioning_admin" => matches!(
            action,
            "observe" | "hold" | "propose" | "actuate" | "commission" | "preempt" | "handoff"
        ),
        "safety_officer" => matches!(
            action,
            "observe"
                | "hold"
                | "propose"
                | "actuate"
                | "commission"
                | "preempt"
                | "handoff"
                | "safety_lockout"
        ),
        _ => false,
    }
}

pub fn is_non_human_spoc_identity(principal: &str, role: &str) -> bool {
    let p = principal.trim().to_ascii_lowercase();
    let r = role.trim().to_ascii_lowercase();
    if NON_HUMAN_ACTORS.contains(&p.as_str()) || NON_HUMAN_ACTORS.contains(&r.as_str()) {
        return true;
    }
    NON_HUMAN_PREFIXES.iter().any(|pfx| p.starts_with(pfx))
}

pub fn normalize_scope_uri(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("scope_uri must be non-empty".into());
    }
    if trimmed.len() > 256 {
        return Err("scope_uri exceeds 256 characters".into());
    }
    let Some(rest_raw) = trimmed.strip_prefix("scope://") else {
        return Err(format!("scope_uri must start with 'scope://', got '{trimmed}'"));
    };
    let rest = rest_raw.trim_end_matches('/');
    if rest.is_empty() {
        return Err("scope_uri must contain at least one path segment after 'scope://'".into());
    }
    let segments: Vec<&str> = rest.split('/').collect();
    if segments.len() > 16 {
        return Err("scope_uri exceeds maximum depth of 16 segments".into());
    }
    for seg in &segments {
        if seg.is_empty() || seg.len() > 64 || *seg == "." || *seg == ".." {
            return Err(format!("invalid scope segment '{seg}' in '{trimmed}'"));
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(format!("invalid scope segment '{seg}' in '{trimmed}'"));
        }
    }
    Ok(format!("scope://{}", segments.join("/")))
}

pub fn scope_covers(lease_scope: &str, target_scope: &str) -> bool {
    if lease_scope == target_scope {
        return true;
    }
    target_scope
        .strip_prefix(lease_scope)
        .is_some_and(|rest| rest.starts_with('/'))
}

pub fn scopes_overlap(scope_a: &str, scope_b: &str) -> bool {
    scope_covers(scope_a, scope_b) || scope_covers(scope_b, scope_a)
}

fn seg_verdict(
    allowed: bool,
    code: &str,
    reason: String,
    req_p: String,
    req_r: String,
    target: String,
    act: String,
    act_p: Option<String>,
    act_r: Option<String>,
    act_s: Option<String>,
) -> SegmentSpocVerdict {
    SegmentSpocVerdict {
        allowed,
        code: code.to_string(),
        reason,
        requester_principal: req_p,
        requester_role: req_r,
        target_scope: target,
        action: act,
        active_principal: act_p,
        active_role: act_r,
        active_scope: act_s,
        zero_pl_sil_credit: true,
        disclaimer: SEGMENT_SPOC_DISCLAIMER,
    }
}

/// Deterministic, fail-closed Segment SPOC + RBAC authority check (0 PL/SIL).
///
/// Mirrors Python `robot_gate.spoc._evaluate_segment_spoc_rule` exactly:
/// - AI/MCP requesters always fail closed (`SEGMENT_SPOC_AI_DENIED`).
/// - Unknown roles, actions, or malformed `scope://` URIs fail closed.
/// - Invalid/tampered lease signatures fail closed (`SEGMENT_SPOC_INVALID_SIGNATURE`).
/// - Software `hold` is always safety-direction for valid human RBAC roles.
/// - Supervisor preemption requires strictly higher RBAC rank.
/// - Live segment `actuate`, `commission`, and `handoff` require an active valid signed lease
///   held by `requester_principal` covering `target_scope`.
#[allow(clippy::too_many_arguments)]
pub fn check_segment_spoc_authority(
    active_principal: Option<&str>,
    active_role: Option<&str>,
    active_scope: Option<&str>,
    active_sig_valid: bool,
    active_expired: bool,
    requester_principal: &str,
    requester_role: &str,
    target_scope: &str,
    action: &str,
) -> SegmentSpocVerdict {
    let req_p = requester_principal.trim().to_string();
    let req_r = requester_role.trim().to_ascii_lowercase();
    let act = action.trim().to_ascii_lowercase();
    let act_p = active_principal
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let act_r = active_role
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let act_s_raw = active_scope
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let norm_target = match normalize_scope_uri(target_scope) {
        Ok(s) => s,
        Err(err) => {
            return seg_verdict(
                false,
                "INVALID_SCOPE_URI",
                format!("INVALID_SCOPE_URI: {err}"),
                req_p,
                req_r,
                target_scope.trim().to_string(),
                act,
                act_p,
                act_r,
                act_s_raw,
            );
        }
    };

    if req_p.is_empty() || is_non_human_spoc_identity(&req_p, &req_r) {
        return seg_verdict(
            false,
            "SEGMENT_SPOC_AI_DENIED",
            format!(
                "SEGMENT_SPOC_AI_DENIED: non-human, AI, or empty requester (principal='{req_p}', role='{req_r}') is denied Segment SPOC authority (fail-closed)"
            ),
            req_p,
            req_r,
            norm_target,
            act,
            act_p,
            act_r,
            act_s_raw,
        );
    }

    let Some(req_rank) = rbac_role_rank(&req_r) else {
        return seg_verdict(
            false,
            "UNKNOWN_RBAC_ROLE",
            format!("UNKNOWN_RBAC_ROLE: '{req_r}' is not a valid Segment SPOC RBAC role (fail-closed)"),
            req_p,
            req_r,
            norm_target,
            act,
            act_p,
            act_r,
            act_s_raw,
        );
    };

    if !VALID_SEGMENT_ACTIONS.contains(&act.as_str()) {
        return seg_verdict(
            false,
            "UNKNOWN_SPOC_ACTION",
            format!("UNKNOWN_SPOC_ACTION: '{act}' is not a recognized Segment SPOC action (fail-closed)"),
            req_p,
            req_r,
            norm_target,
            act,
            act_p,
            act_r,
            act_s_raw,
        );
    }

    if !rbac_role_allows_action(&req_r, &act) {
        return seg_verdict(
            false,
            "RBAC_PERMISSION_DENIED",
            format!("RBAC_PERMISSION_DENIED: role '{req_r}' is not permitted to perform '{act}'"),
            req_p,
            req_r,
            norm_target,
            act,
            act_p,
            act_r,
            act_s_raw,
        );
    }

    // Software HOLD is always safety-direction for any recognized human RBAC role.
    if act == "hold" {
        return seg_verdict(
            true,
            "SEGMENT_SPOC_HOLD_ALLOWED",
            format!("Software HOLD allowed for human role '{req_r}' on '{norm_target}' (0 PL/SIL)"),
            req_p,
            req_r,
            norm_target,
            act,
            act_p,
            act_r,
            act_s_raw,
        );
    }

    let has_lease = act_p.is_some() || act_r.is_some() || act_s_raw.is_some();
    if has_lease {
        let norm_active_scope = match act_s_raw.as_deref() {
            Some(raw) => match normalize_scope_uri(raw) {
                Ok(s) => s,
                Err(err) => {
                    return seg_verdict(
                        false,
                        "SEGMENT_SPOC_INVALID_SCOPE",
                        format!("SEGMENT_SPOC_INVALID_SCOPE: active lease has invalid scope ({err}); fail-closed"),
                        req_p,
                        req_r,
                        norm_target,
                        act,
                        act_p,
                        act_r,
                        act_s_raw,
                    );
                }
            },
            None => {
                return seg_verdict(
                    false,
                    "SEGMENT_SPOC_INVALID_SCOPE",
                    "SEGMENT_SPOC_INVALID_SCOPE: active lease missing scope_uri (fail-closed)".into(),
                    req_p,
                    req_r,
                    norm_target,
                    act,
                    act_p,
                    act_r,
                    act_s_raw,
                );
            }
        };

        if scopes_overlap(&norm_active_scope, &norm_target) {
            if !active_sig_valid {
                return seg_verdict(
                    false,
                    "SEGMENT_SPOC_INVALID_SIGNATURE",
                    format!(
                        "SEGMENT_SPOC_INVALID_SIGNATURE: lease on '{norm_active_scope}' failed cryptographic signature verification (fail-closed)"
                    ),
                    req_p,
                    req_r,
                    norm_target,
                    act,
                    act_p,
                    act_r,
                    Some(norm_active_scope),
                );
            }

            if !active_expired {
                let Some(holder_p) = act_p.clone() else {
                    return seg_verdict(
                        false,
                        "SEGMENT_SPOC_INVALID_HOLDER",
                        "SEGMENT_SPOC_INVALID_HOLDER: active lease missing principal_id (fail-closed)".into(),
                        req_p,
                        req_r,
                        norm_target,
                        act,
                        act_p,
                        act_r,
                        Some(norm_active_scope),
                    );
                };
                let Some(holder_r) = act_r.clone() else {
                    return seg_verdict(
                        false,
                        "UNKNOWN_ACTIVE_RBAC_ROLE",
                        "UNKNOWN_ACTIVE_RBAC_ROLE: active lease missing role (fail-closed)".into(),
                        req_p,
                        req_r,
                        norm_target,
                        act,
                        Some(holder_p),
                        act_r,
                        Some(norm_active_scope),
                    );
                };
                if is_non_human_spoc_identity(&holder_p, &holder_r) {
                    return seg_verdict(
                        false,
                        "SEGMENT_SPOC_AI_DENIED",
                        format!("SEGMENT_SPOC_AI_DENIED: active lease holder '{holder_p}' is non-human (fail-closed)"),
                        req_p,
                        req_r,
                        norm_target,
                        act,
                        Some(holder_p),
                        Some(holder_r),
                        Some(norm_active_scope),
                    );
                }
                let Some(holder_rank) = rbac_role_rank(&holder_r) else {
                    return seg_verdict(
                        false,
                        "UNKNOWN_ACTIVE_RBAC_ROLE",
                        format!("UNKNOWN_ACTIVE_RBAC_ROLE: active lease role '{holder_r}' is unrecognized (fail-closed)"),
                        req_p,
                        req_r,
                        norm_target,
                        act,
                        Some(holder_p),
                        Some(holder_r),
                        Some(norm_active_scope),
                    );
                };

                if holder_p == req_p && scope_covers(&norm_active_scope, &norm_target) {
                    if req_rank > holder_rank || !rbac_role_allows_action(&holder_r, &act) {
                        return seg_verdict(
                            false,
                            "RBAC_PERMISSION_DENIED",
                            format!(
                                "RBAC_PERMISSION_DENIED: signed lease role '{holder_r}' for '{holder_p}' does not permit requester role '{req_r}' or action '{act}'"
                            ),
                            req_p,
                            req_r,
                            norm_target,
                            act,
                            Some(holder_p),
                            Some(holder_r),
                            Some(norm_active_scope),
                        );
                    }
                    return seg_verdict(
                        true,
                        "SEGMENT_SPOC_HELD_BY_REQUESTER",
                        format!(
                            "Segment SPOC authority held by '{holder_p}' ({holder_r}) covering '{norm_target}'"
                        ),
                        req_p,
                        req_r,
                        norm_target,
                        act,
                        Some(holder_p),
                        Some(holder_r),
                        Some(norm_active_scope),
                    );
                }

                if act == "observe" {
                    return seg_verdict(
                        true,
                        "SEGMENT_SPOC_OBSERVE_ALLOWED",
                        format!("Read-only observation allowed for '{req_p}' ({req_r}) on '{norm_target}'"),
                        req_p,
                        req_r,
                        norm_target,
                        act,
                        Some(holder_p),
                        Some(holder_r),
                        Some(norm_active_scope),
                    );
                }

                if act == "preempt" || act == "safety_lockout" {
                    if req_rank > holder_rank {
                        return seg_verdict(
                            true,
                            "SEGMENT_SPOC_PREEMPT_ALLOWED",
                            format!(
                                "Supervisor '{req_p}' ({req_r}) permitted to preempt '{holder_p}' ({holder_r}) on '{norm_target}'"
                            ),
                            req_p,
                            req_r,
                            norm_target,
                            act,
                            Some(holder_p),
                            Some(holder_r),
                            Some(norm_active_scope),
                        );
                    }
                    return seg_verdict(
                        false,
                        "SEGMENT_SPOC_PREEMPT_DENIED",
                        format!(
                            "SEGMENT_SPOC_PREEMPT_DENIED: role '{req_r}' cannot preempt active holder '{holder_p}' with role '{holder_r}'"
                        ),
                        req_p,
                        req_r,
                        norm_target,
                        act,
                        Some(holder_p),
                        Some(holder_r),
                        Some(norm_active_scope),
                    );
                }

                return seg_verdict(
                    false,
                    "SEGMENT_SPOC_CONFLICT",
                    format!(
                        "SEGMENT_SPOC_CONFLICT: '{holder_p}' ({holder_r}) holds active Segment SPOC lease on '{norm_active_scope}'; '{req_p}' denied '{act}' on '{norm_target}'"
                    ),
                    req_p,
                    req_r,
                    norm_target,
                    act,
                    Some(holder_p),
                    Some(holder_r),
                    Some(norm_active_scope),
                );
            }
        }
    }

    if matches!(act.as_str(), "actuate" | "commission" | "handoff") {
        let code = if has_lease && active_expired {
            "SEGMENT_SPOC_LEASE_EXPIRED"
        } else {
            "SEGMENT_SPOC_LEASE_REQUIRED"
        };
        return seg_verdict(
            false,
            code,
            format!(
                "{code}: action '{act}' on '{norm_target}' requires an active signed Segment SPOC lease held by '{req_p}'"
            ),
            req_p,
            req_r,
            norm_target,
            act,
            None,
            None,
            None,
        );
    }

    seg_verdict(
        true,
        "NO_ACTIVE_SEGMENT_SPOC",
        format!("No conflicting Segment SPOC lease active on '{norm_target}'"),
        req_p,
        req_r,
        norm_target,
        act,
        None,
        None,
        None,
    )
}
