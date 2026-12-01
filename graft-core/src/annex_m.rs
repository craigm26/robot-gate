//! EN ISO 10218-2:2025 Annex M (absorbing ISO/TS 15066:2016 Table A.2)
//! Deterministic 29-body-region biomechanical contact pre-flight reference checker.
//!
//! Strictly 0 PL/SIL software pre-flight check. Physical power and force limiting (PFL)
//! validation with calibrated biofidelic measuring equipment remains mandatory.

pub const ANNEX_M_DISCLAIMER: &str = "Deterministic software pre-flight check claiming 0 PL/SIL credit. Physical power and force limiting (PFL) validation with calibrated biofidelic measuring equipment and a formal ISO 12100 risk assessment remain mandatory.";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AnnexMRegionLimit {
    pub region_id: &'static str,
    pub body_area: &'static str,
    pub quasi_static_pressure_n_cm2: f64,
    pub quasi_static_force_n: f64,
    /// `None` when EN ISO 10218-2:2025 Annex M does not permit elevated transient contact limits.
    pub transient_pressure_n_cm2: Option<f64>,
    pub transient_force_n: Option<f64>,
}

/// Complete 29 body regions from EN ISO 10218-2:2025 Annex M (absorbed ISO/TS 15066:2016 Table A.2),
/// matching `robot_gate.mechanics.ISO_10218_2_2025_ANNEX_M_LIMITS` 1-to-1.
/// Skull/forehead, face, and front neck/larynx do not permit elevated transient contact limits.
pub const ANNEX_M_REGIONS: [AnnexMRegionLimit; 29] = [
    AnnexMRegionLimit {
        region_id: "skull_forehead",
        body_area: "Skull and forehead",
        quasi_static_pressure_n_cm2: 130.0,
        quasi_static_force_n: 130.0,
        transient_pressure_n_cm2: None,
        transient_force_n: None,
    },
    AnnexMRegionLimit {
        region_id: "face",
        body_area: "Face",
        quasi_static_pressure_n_cm2: 110.0,
        quasi_static_force_n: 65.0,
        transient_pressure_n_cm2: None,
        transient_force_n: None,
    },
    AnnexMRegionLimit {
        region_id: "neck_muscles",
        body_area: "Neck (sides and back)",
        quasi_static_pressure_n_cm2: 140.0,
        quasi_static_force_n: 150.0,
        transient_pressure_n_cm2: Some(280.0),
        transient_force_n: Some(300.0),
    },
    AnnexMRegionLimit {
        region_id: "neck_larynx",
        body_area: "Neck (front / larynx)",
        quasi_static_pressure_n_cm2: 140.0,
        quasi_static_force_n: 35.0,
        transient_pressure_n_cm2: None,
        transient_force_n: None,
    },
    AnnexMRegionLimit {
        region_id: "back_shoulders",
        body_area: "Back and shoulders",
        quasi_static_pressure_n_cm2: 210.0,
        quasi_static_force_n: 210.0,
        transient_pressure_n_cm2: Some(420.0),
        transient_force_n: Some(420.0),
    },
    AnnexMRegionLimit {
        region_id: "chest",
        body_area: "Chest",
        quasi_static_pressure_n_cm2: 120.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(240.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "abdomen",
        body_area: "Abdomen",
        quasi_static_pressure_n_cm2: 140.0,
        quasi_static_force_n: 110.0,
        transient_pressure_n_cm2: Some(280.0),
        transient_force_n: Some(220.0),
    },
    AnnexMRegionLimit {
        region_id: "pelvis",
        body_area: "Pelvis",
        quasi_static_pressure_n_cm2: 210.0,
        quasi_static_force_n: 180.0,
        transient_pressure_n_cm2: Some(420.0),
        transient_force_n: Some(360.0),
    },
    AnnexMRegionLimit {
        region_id: "upper_arm_elbow",
        body_area: "Upper arm and elbow joint",
        quasi_static_pressure_n_cm2: 190.0,
        quasi_static_force_n: 150.0,
        transient_pressure_n_cm2: Some(380.0),
        transient_force_n: Some(300.0),
    },
    AnnexMRegionLimit {
        region_id: "lower_arm_wrist",
        body_area: "Lower arm and wrist joint",
        quasi_static_pressure_n_cm2: 180.0,
        quasi_static_force_n: 160.0,
        transient_pressure_n_cm2: Some(360.0),
        transient_force_n: Some(320.0),
    },
    AnnexMRegionLimit {
        region_id: "hand_back_dominant",
        body_area: "Back of dominant hand",
        quasi_static_pressure_n_cm2: 200.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(400.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "hand_back_non_dominant",
        body_area: "Back of non-dominant hand",
        quasi_static_pressure_n_cm2: 190.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(380.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "hand_palm_dominant",
        body_area: "Palm of dominant hand",
        quasi_static_pressure_n_cm2: 260.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(520.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "hand_palm_non_dominant",
        body_area: "Palm of non-dominant hand",
        quasi_static_pressure_n_cm2: 260.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(520.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "index_finger_pad_dominant",
        body_area: "Index finger pad (dominant)",
        quasi_static_pressure_n_cm2: 300.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(600.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "index_finger_pad_non_dominant",
        body_area: "Index finger pad (non-dominant)",
        quasi_static_pressure_n_cm2: 270.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(540.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "index_finger_end_dominant",
        body_area: "Index finger end joint (dominant)",
        quasi_static_pressure_n_cm2: 280.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(560.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "index_finger_end_non_dominant",
        body_area: "Index finger end joint (non-dominant)",
        quasi_static_pressure_n_cm2: 220.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(440.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "thenar_eminence",
        body_area: "Thenar eminence (thumb base)",
        quasi_static_pressure_n_cm2: 200.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(400.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "hypothenar_eminence",
        body_area: "Hypothenar eminence (palm edge)",
        quasi_static_pressure_n_cm2: 200.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(400.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "thumb_pad",
        body_area: "Thumb pad",
        quasi_static_pressure_n_cm2: 260.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(520.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "middle_finger_pad",
        body_area: "Middle finger pad",
        quasi_static_pressure_n_cm2: 280.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(560.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "ring_finger_pad",
        body_area: "Ring finger pad",
        quasi_static_pressure_n_cm2: 260.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(520.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "little_finger_pad",
        body_area: "Little finger pad",
        quasi_static_pressure_n_cm2: 220.0,
        quasi_static_force_n: 140.0,
        transient_pressure_n_cm2: Some(440.0),
        transient_force_n: Some(280.0),
    },
    AnnexMRegionLimit {
        region_id: "thigh_knee",
        body_area: "Thigh and knee",
        quasi_static_pressure_n_cm2: 250.0,
        quasi_static_force_n: 220.0,
        transient_pressure_n_cm2: Some(500.0),
        transient_force_n: Some(440.0),
    },
    AnnexMRegionLimit {
        region_id: "lower_leg",
        body_area: "Lower leg (shin/calf)",
        quasi_static_pressure_n_cm2: 220.0,
        quasi_static_force_n: 130.0,
        transient_pressure_n_cm2: Some(440.0),
        transient_force_n: Some(260.0),
    },
    AnnexMRegionLimit {
        region_id: "ankle_joint",
        body_area: "Ankle joint",
        quasi_static_pressure_n_cm2: 200.0,
        quasi_static_force_n: 130.0,
        transient_pressure_n_cm2: Some(400.0),
        transient_force_n: Some(260.0),
    },
    AnnexMRegionLimit {
        region_id: "foot_dorsum",
        body_area: "Top of foot",
        quasi_static_pressure_n_cm2: 180.0,
        quasi_static_force_n: 130.0,
        transient_pressure_n_cm2: Some(360.0),
        transient_force_n: Some(260.0),
    },
    AnnexMRegionLimit {
        region_id: "lumbar_spine",
        body_area: "Lumbar spine / lower back",
        quasi_static_pressure_n_cm2: 210.0,
        quasi_static_force_n: 210.0,
        transient_pressure_n_cm2: Some(420.0),
        transient_force_n: Some(420.0),
    },
];

#[derive(Debug, Clone, PartialEq)]
pub struct AnnexMContactVerdict {
    pub allowed: bool,
    pub body_region: String,
    pub body_area: Option<String>,
    pub transient: bool,
    pub force_n: f64,
    pub max_force_n: Option<f64>,
    pub force_margin_n: Option<f64>,
    pub pressure_n_cm2: Option<f64>,
    pub max_pressure_n_cm2: Option<f64>,
    pub pressure_margin_n_cm2: Option<f64>,
    pub reasons: Vec<String>,
    pub zero_pl_sil_credit: bool,
    pub disclaimer: &'static str,
}

/// Look up an EN ISO 10218-2:2025 Annex M body region (case-insensitive, trimmed).
pub fn lookup_annex_m_region(body_region: &str) -> Option<&'static AnnexMRegionLimit> {
    let key = body_region.trim().to_ascii_lowercase();
    ANNEX_M_REGIONS.iter().find(|r| r.region_id == key)
}

/// Return all 29 EN ISO 10218-2:2025 Annex M body region reference limits.
pub fn list_annex_m_regions() -> &'static [AnnexMRegionLimit] {
    &ANNEX_M_REGIONS
}

/// Deterministic, fail-closed pre-flight check of contact force (N) and optional pressure (N/cm^2)
/// against EN ISO 10218-2:2025 Annex M reference limits.
pub fn check_annex_m_contact(
    body_region: &str,
    force_n: f64,
    pressure_n_cm2: Option<f64>,
    transient: bool,
) -> AnnexMContactVerdict {
    let fail = |region: String,
                area: Option<String>,
                f: f64,
                max_f: Option<f64>,
                p: Option<f64>,
                max_p: Option<f64>,
                reason: String| AnnexMContactVerdict {
        allowed: false,
        body_region: region,
        body_area: area,
        transient,
        force_n: f,
        max_force_n: max_f,
        force_margin_n: max_f.map(|mf| mf - f),
        pressure_n_cm2: p,
        max_pressure_n_cm2: max_p,
        pressure_margin_n_cm2: match (max_p, p) {
            (Some(mp), Some(pv)) => Some(mp - pv),
            _ => None,
        },
        reasons: vec![reason],
        zero_pl_sil_credit: true,
        disclaimer: ANNEX_M_DISCLAIMER,
    };

    if !force_n.is_finite() || force_n < 0.0 {
        return fail(
            body_region.trim().to_ascii_lowercase(),
            None,
            force_n,
            None,
            pressure_n_cm2,
            None,
            format!("INVALID_FORCE: force_n={force_n} must be finite and >= 0 (fail-closed)"),
        );
    }

    if let Some(p) = pressure_n_cm2 {
        if !p.is_finite() || p < 0.0 {
            return fail(
                body_region.trim().to_ascii_lowercase(),
                None,
                force_n,
                None,
                Some(p),
                None,
                format!("INVALID_PRESSURE: pressure_n_cm2={p} must be finite and >= 0 (fail-closed)"),
            );
        }
    }

    let Some(spec) = lookup_annex_m_region(body_region) else {
        return fail(
            body_region.trim().to_ascii_lowercase(),
            None,
            force_n,
            None,
            pressure_n_cm2,
            None,
            format!(
                "UNKNOWN_BODY_REGION: '{body_region}' is not in the 29 EN ISO 10218-2:2025 Annex M regions (fail-closed)"
            ),
        );
    };

    let (max_f, max_p) = if transient {
        (spec.transient_force_n, spec.transient_pressure_n_cm2)
    } else {
        (
            Some(spec.quasi_static_force_n),
            Some(spec.quasi_static_pressure_n_cm2),
        )
    };

    let mut reasons = Vec::new();
    let mode_label = if transient { "transient" } else { "quasi_static" };

    if transient && (max_f.is_none() || max_p.is_none()) {
        reasons.push(format!(
            "TRANSIENT_CONTACT_PROHIBITED: EN ISO 10218-2:2025 Annex M does not permit elevated transient contact for '{}' ({})",
            spec.region_id, spec.body_area
        ));
    } else {
        if let Some(mf) = max_f {
            if force_n > mf {
                reasons.push(format!(
                    "FORCE_LIMIT_EXCEEDED: {force_n:.2} N > {mf:.2} N ({mode_label} limit for {})",
                    spec.region_id
                ));
            }
        }
        if let (Some(pv), Some(mp)) = (pressure_n_cm2, max_p) {
            if pv > mp {
                reasons.push(format!(
                    "PRESSURE_LIMIT_EXCEEDED: {pv:.2} N/cm2 > {mp:.2} N/cm2 ({mode_label} limit for {})",
                    spec.region_id
                ));
            }
        }
    }

    AnnexMContactVerdict {
        allowed: reasons.is_empty(),
        body_region: spec.region_id.to_string(),
        body_area: Some(spec.body_area.to_string()),
        transient,
        force_n,
        max_force_n: max_f,
        force_margin_n: max_f.map(|mf| mf - force_n),
        pressure_n_cm2,
        max_pressure_n_cm2: max_p,
        pressure_margin_n_cm2: match (max_p, pressure_n_cm2) {
            (Some(mp), Some(pv)) => Some(mp - pv),
            _ => None,
        },
        reasons,
        zero_pl_sil_credit: true,
        disclaimer: ANNEX_M_DISCLAIMER,
    }
}
