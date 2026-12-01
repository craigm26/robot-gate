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
