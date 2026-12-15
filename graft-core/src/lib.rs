//! Graft Robotics Rust Hot-Path Kernel (`graft_core`).
//!
//! Compiles both as a native Rust library (used by `graft-watchdog`) and as a
//! zero-overhead Python extension module via PyO3 + maturin (`--features python`).

pub mod annex_m;
pub mod kernel;
pub mod spoc;

#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::PyDict;

#[cfg(feature = "python")]
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// graft-verify's checks (passport, canonical JSON, log chain, RCAN key files), JSON in and out.
/// The same dispatcher the website runs as WebAssembly. `op` numbers are in graft-verify/src/wasm.rs.
#[cfg(feature = "python")]
#[pyfunction]
fn verify_json(op: u32, request: &str) -> String {
    graft_verify::wasm::dispatch_text(op, request.as_bytes())
}

#[cfg(feature = "python")]
#[pyfunction]
fn box_signed_distance(bmin: [f64; 3], bmax: [f64; 3], p: [f64; 3]) -> f64 {
    kernel::box_signed_distance(bmin, bmax, p)
}

#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (waypoints, ws_min, ws_max, keepouts, samples_per_segment=10))]
fn check_swept_path(
    waypoints: Vec<[f64; 3]>,
    ws_min: [f64; 3],
    ws_max: [f64; 3],
    keepouts: Vec<(String, [f64; 3], [f64; 3])>,
    samples_per_segment: usize,
) -> (bool, f64, Option<String>, usize) {
    let zones: Vec<kernel::KeepoutZone> = keepouts
        .into_iter()
        .map(|(name, bmin, bmax)| kernel::KeepoutZone { name, bmin, bmax })
        .collect();
    let v = kernel::check_swept_path(&waypoints, ws_min, ws_max, &zones, samples_per_segment);
    (v.allowed, v.min_margin_m, v.violator, v.samples_checked)
}

#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (points, voxel_size_m=0.04, mesh_id="live_env"))]
fn build_voxel_mesh_obj(
    points: Vec<[f64; 3]>,
    voxel_size_m: f64,
    mesh_id: &str,
) -> Option<(usize, usize, usize, [f64; 3], [f64; 3], String)> {
    kernel::build_voxel_mesh_obj(&points, voxel_size_m, mesh_id).map(|m| {
        (
            m.voxel_count,
            m.vertex_count,
            m.face_count,
            m.bmin,
            m.bmax,
            m.obj_text,
        )
    })
}

#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (body_region, force_n, pressure_n_cm2=None, transient=false))]
fn check_annex_m_contact<'py>(
    py: Python<'py>,
    body_region: &str,
    force_n: f64,
    pressure_n_cm2: Option<f64>,
    transient: bool,
) -> PyResult<Bound<'py, PyDict>> {
    let v = annex_m::check_annex_m_contact(body_region, force_n, pressure_n_cm2, transient);
    let d = PyDict::new(py);
    d.set_item("allowed", v.allowed)?;
    d.set_item("body_region", v.body_region)?;
    d.set_item("body_area", v.body_area)?;
    d.set_item("transient", v.transient)?;
    d.set_item("force_n", v.force_n)?;
    d.set_item("max_force_n", v.max_force_n)?;
    d.set_item("force_margin_n", v.force_margin_n)?;
    d.set_item("pressure_n_cm2", v.pressure_n_cm2)?;
    d.set_item("max_pressure_n_cm2", v.max_pressure_n_cm2)?;
    d.set_item("pressure_margin_n_cm2", v.pressure_margin_n_cm2)?;
    d.set_item("reasons", v.reasons)?;
    d.set_item("zero_pl_sil_credit", v.zero_pl_sil_credit)?;
    d.set_item("disclaimer", v.disclaimer)?;
    Ok(d)
}

#[cfg(feature = "python")]
#[pyfunction]
fn list_annex_m_regions<'py>(py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
    let mut out = Vec::with_capacity(annex_m::ANNEX_M_REGIONS.len());
    for r in annex_m::list_annex_m_regions() {
        let d = PyDict::new(py);
        d.set_item("region_id", r.region_id)?;
        d.set_item("body_area", r.body_area)?;
        d.set_item("quasi_static_pressure_n_cm2", r.quasi_static_pressure_n_cm2)?;
        d.set_item("quasi_static_force_n", r.quasi_static_force_n)?;
        d.set_item("transient_pressure_n_cm2", r.transient_pressure_n_cm2)?;
        d.set_item("transient_force_n", r.transient_force_n)?;
        out.push(d);
    }
    Ok(out)
}

#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (active_holder=None, requester="ai_planner"))]
fn check_spoc_authority<'py>(
    py: Python<'py>,
    active_holder: Option<&str>,
    requester: &str,
) -> PyResult<Bound<'py, PyDict>> {
    let v = spoc::check_spoc_authority(active_holder, requester);
    let d = PyDict::new(py);
    d.set_item("allowed", v.allowed)?;
    d.set_item("active_holder", v.active_holder)?;
    d.set_item("requester", v.requester)?;
    d.set_item("reason", v.reason)?;
    d.set_item("zero_pl_sil_credit", v.zero_pl_sil_credit)?;
    d.set_item("disclaimer", v.disclaimer)?;
    Ok(d)
}

#[cfg(feature = "python")]
#[pyfunction]
#[pyo3(signature = (
    active_principal=None,
    active_role=None,
    active_scope=None,
    active_sig_valid=true,
    active_expired=false,
    requester_principal="",
    requester_role="viewer",
    target_scope="scope://default",
    action="observe"
))]
#[allow(clippy::too_many_arguments)]
fn check_segment_spoc_authority<'py>(
    py: Python<'py>,
    active_principal: Option<&str>,
    active_role: Option<&str>,
    active_scope: Option<&str>,
    active_sig_valid: bool,
    active_expired: bool,
    requester_principal: &str,
    requester_role: &str,
    target_scope: &str,
    action: &str,
) -> PyResult<Bound<'py, PyDict>> {
    let v = spoc::check_segment_spoc_authority(
        active_principal,
        active_role,
        active_scope,
        active_sig_valid,
        active_expired,
        requester_principal,
        requester_role,
        target_scope,
        action,
    );
    let d = PyDict::new(py);
    d.set_item("allowed", v.allowed)?;
    d.set_item("code", v.code)?;
    d.set_item("reason", v.reason)?;
    d.set_item("requester_principal", v.requester_principal)?;
    d.set_item("requester_role", v.requester_role)?;
    d.set_item("target_scope", v.target_scope)?;
    d.set_item("action", v.action)?;
    d.set_item("active_principal", v.active_principal)?;
    d.set_item("active_role", v.active_role)?;
    d.set_item("active_scope", v.active_scope)?;
    d.set_item("zero_pl_sil_credit", v.zero_pl_sil_credit)?;
    d.set_item("disclaimer", v.disclaimer)?;
    Ok(d)
}

#[cfg(feature = "python")]
#[pymodule]
fn graft_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(verify_json, m)?)?;
    m.add_function(wrap_pyfunction!(box_signed_distance, m)?)?;
    m.add_function(wrap_pyfunction!(check_swept_path, m)?)?;
    m.add_function(wrap_pyfunction!(build_voxel_mesh_obj, m)?)?;
    m.add_function(wrap_pyfunction!(check_annex_m_contact, m)?)?;
    m.add_function(wrap_pyfunction!(list_annex_m_regions, m)?)?;
    m.add_function(wrap_pyfunction!(check_spoc_authority, m)?)?;
    m.add_function(wrap_pyfunction!(check_segment_spoc_authority, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::kernel::{box_signed_distance, build_voxel_mesh_obj, check_swept_path, KeepoutZone};

    #[test]
    fn test_nan_keepout_fails_closed() {
        let ko = vec![KeepoutZone {
            name: "bad_ko".into(),
            bmin: [f64::NAN, 0.0, 0.0],
            bmax: [1.0, 1.0, 1.0],
        }];
        let v = check_swept_path(&[[0.0, 0.0, 0.5]], [-1.0, -1.0, 0.0], [1.0, 1.0, 1.0], &ko, 5);
        assert!(!v.allowed);
        assert!(v.min_margin_m.is_infinite() && v.min_margin_m < 0.0);
        assert_eq!(v.violator.as_deref(), Some("INVALID_KEEPOUT:bad_ko"));

        let inf_ko = vec![KeepoutZone {
            name: "inf_ko".into(),
            bmin: [0.0, 0.0, 0.0],
            bmax: [f64::INFINITY, 1.0, 1.0],
        }];
        let v_inf = check_swept_path(
            &[[0.0, 0.0, 0.5]],
            [-1.0, -1.0, 0.0],
            [1.0, 1.0, 1.0],
            &inf_ko,
            5,
        );
        assert!(!v_inf.allowed);
        assert_eq!(v_inf.violator.as_deref(), Some("INVALID_KEEPOUT:inf_ko"));
    }

    #[test]
    fn test_inverted_keepout_and_workspace_fail_closed() {
        // Inverted keepout: bmin > bmax
        let inv_ko = vec![KeepoutZone {
            name: "inv_ko".into(),
            bmin: [1.0, 1.0, 1.0],
            bmax: [0.0, 0.0, 0.0],
        }];
        let v = check_swept_path(
            &[[0.5, 0.5, 0.5]],
            [-1.0, -1.0, 0.0],
            [1.0, 1.0, 1.0],
            &inv_ko,
            5,
        );
        assert!(!v.allowed);
        assert!(v.min_margin_m.is_infinite() && v.min_margin_m < 0.0);
        assert_eq!(v.violator.as_deref(), Some("INVALID_KEEPOUT:inv_ko"));

        // Inverted workspace box
        let v_ws = check_swept_path(
            &[[0.0, 0.0, 0.5]],
            [1.0, 1.0, 1.0],
            [-1.0, -1.0, 0.0],
            &[],
            5,
        );
        assert!(!v_ws.allowed);
        assert_eq!(v_ws.violator.as_deref(), Some("INVALID_WORKSPACE_BOX"));

        // Direct box_signed_distance on inverted box fails closed
        let sd = box_signed_distance([1.0, 1.0, 1.0], [0.0, 0.0, 0.0], [0.5, 0.5, 0.5]);
        assert!(sd.is_infinite() && sd < 0.0);
    }

    #[test]
    fn test_voxel_mesh_nan_size_and_overflow_coords_fail_closed() {
        let pts = [[0.1, 0.2, 0.3]];
        assert!(build_voxel_mesh_obj(&pts, f64::NAN, "nan_mesh").is_none());
        assert!(build_voxel_mesh_obj(&pts, f64::INFINITY, "inf_mesh").is_none());
        assert!(build_voxel_mesh_obj(&pts, 0.0, "zero_mesh").is_none());
        assert!(build_voxel_mesh_obj(&pts, -0.05, "neg_mesh").is_none());

        // Extreme coordinates that would overflow i32 are skipped safely
        let huge = [[1e20, 0.0, 0.0], [-1e20, 0.0, 0.0], [f64::NAN, 0.0, 0.0]];
        assert!(build_voxel_mesh_obj(&huge, 0.05, "overflow_mesh").is_none());

        // Mixed valid + overflowing coordinates keep only the valid voxel without panic/overflow
        let mixed = [[1e20, 0.0, 0.0], [0.1, 0.2, 0.3]];
        let out = build_voxel_mesh_obj(&mixed, 0.05, "mixed_mesh").unwrap();
        assert_eq!(out.voxel_count, 1);
        assert!(!out.obj_text.contains("NaN"));
        assert!(out.bmin.iter().all(|v| v.is_finite()));
        assert!(out.bmax.iter().all(|v| v.is_finite()));
    }

    #[test]
    fn test_continuous_slab_catches_2mm_thin_wall_with_2_samples() {
        // 1.0 m segment from x=0.0 to x=1.0 with samples_per_segment=2 (endpoints only in discrete sampling!)
        // A 2 mm thin light-curtain / fixture wall sits right in the middle: x in [0.499, 0.501].
        let thin_wall = vec![KeepoutZone {
            name: "thin_curtain_2mm".into(),
            bmin: [0.499, -0.5, 0.0],
            bmax: [0.501, 0.5, 1.0],
        }];
        let v = check_swept_path(
            &[[0.0, 0.0, 0.5], [1.0, 0.0, 0.5]],
            [-0.5, -1.0, 0.0],
            [1.5, 1.0, 1.0],
            &thin_wall,
            2,
        );
        assert!(!v.allowed, "continuous Kay-Kajiya slab must catch 2 mm wall even with samples_per_segment=2");
        assert_eq!(v.violator.as_deref(), Some("KEEPOUT:thin_curtain_2mm"));
        assert!((v.min_margin_m - (-0.001)).abs() < 1e-12, "expected exact -0.001 m penetration, got {}", v.min_margin_m);
        assert_eq!(v.samples_checked, 2);
    }

    #[test]
    fn test_continuous_exact_corner_clearance_and_workspace_boundary() {
        // Segment passes near corner (0, 1, 0.5) of unit keepout box [0, 1]^3 without intersecting:
        // closest point on segment (-1, 0.5, 0.5) -> (0.5, 2.0, 0.5) is (-0.25, 1.25, 0.5),
        // exact Euclidean distance = sqrt(0.25^2 + 0.25^2) = sqrt(2)/4 ~= 0.3535533905932738.
        let ko = vec![KeepoutZone {
            name: "fixture_cube".into(),
            bmin: [0.0, 0.0, 0.0],
            bmax: [1.0, 1.0, 1.0],
        }];
        let v_clear = check_swept_path(
            &[[-1.0, 0.5, 0.5], [0.5, 2.0, 0.5]],
            [-2.0, -2.0, -1.0],
            [3.0, 3.0, 2.0],
            &ko,
            2,
        );
        let expected = (0.25_f64 * 0.25 + 0.25 * 0.25).sqrt();
        assert!(v_clear.allowed);
        assert!(v_clear.violator.is_none());
        assert!(
            (v_clear.min_margin_m - expected).abs() < 1e-12,
            "expected exact corner clearance {}, got {}",
            expected,
            v_clear.min_margin_m
        );

        // Workspace boundary violation
        let v_ws = check_swept_path(
            &[[0.0, 0.0, 0.5], [1.2, 0.0, 0.5]],
            [-1.0, -1.0, 0.0],
            [1.0, 1.0, 1.0],
            &[],
            2,
        );
        assert!(!v_ws.allowed);
        assert_eq!(v_ws.violator.as_deref(), Some("WORKSPACE_BOUNDARY"));
        assert!((v_ws.min_margin_m - (-0.2)).abs() < 1e-12);
    }

    #[test]
    fn test_annex_m_all_29_regions_quasi_static_and_transient_boundaries() {
        use super::annex_m::{check_annex_m_contact, list_annex_m_regions};
        use std::collections::HashSet;

        let regions = list_annex_m_regions();
        assert_eq!(regions.len(), 29, "EN ISO 10218-2:2025 Annex M must contain all 29 regions");

        let mut seen = HashSet::new();
        for r in regions {
            assert!(seen.insert(r.region_id), "duplicate region_id {}", r.region_id);

            // Quasi-static exact boundary: allowed with margin 0.0
            let qs_ok = check_annex_m_contact(
                r.region_id,
                r.quasi_static_force_n,
                Some(r.quasi_static_pressure_n_cm2),
                false,
            );
            assert!(qs_ok.allowed, "quasi-static exact limit should pass for {}", r.region_id);
            assert_eq!(qs_ok.force_margin_n, Some(0.0));
            assert_eq!(qs_ok.pressure_margin_n_cm2, Some(0.0));
            assert!(qs_ok.zero_pl_sil_credit);
            assert!(!qs_ok.disclaimer.contains('\u{2014}'));

            // Quasi-static force exceeded -> denied
            let qs_over_f = check_annex_m_contact(
                r.region_id,
                r.quasi_static_force_n + 0.1,
                Some(r.quasi_static_pressure_n_cm2),
                false,
            );
            assert!(!qs_over_f.allowed, "force over limit must deny for {}", r.region_id);
            assert!(qs_over_f.reasons.iter().any(|m| m.starts_with("FORCE_LIMIT_EXCEEDED")));
            assert!(qs_over_f.force_margin_n.unwrap() < 0.0);

            // Quasi-static pressure exceeded -> denied
            let qs_over_p = check_annex_m_contact(
                r.region_id,
                r.quasi_static_force_n,
                Some(r.quasi_static_pressure_n_cm2 + 0.1),
                false,
            );
            assert!(!qs_over_p.allowed, "pressure over limit must deny for {}", r.region_id);
            assert!(qs_over_p.reasons.iter().any(|m| m.starts_with("PRESSURE_LIMIT_EXCEEDED")));

            // Transient checks: skull/forehead/face/neck_larynx must deny transient contact;
            // all other 26 regions have 2x transient limits.
            match (r.transient_force_n, r.transient_pressure_n_cm2) {
                (None, None) => {
                    assert!(
                        matches!(r.region_id, "skull_forehead" | "face" | "neck_larynx"),
                        "unexpected transient prohibition on {}",
                        r.region_id
                    );
                    let tr_denied = check_annex_m_contact(r.region_id, 1.0, Some(1.0), true);
                    assert!(!tr_denied.allowed);
                    assert!(tr_denied
                        .reasons
                        .iter()
                        .any(|m| m.starts_with("TRANSIENT_CONTACT_PROHIBITED")));
                }
                (Some(tf), Some(tp)) => {
                    assert!((tf - 2.0 * r.quasi_static_force_n).abs() < 1e-9);
                    assert!((tp - 2.0 * r.quasi_static_pressure_n_cm2).abs() < 1e-9);
                    let tr_ok = check_annex_m_contact(r.region_id, tf, Some(tp), true);
                    assert!(tr_ok.allowed, "transient exact limit should pass for {}", r.region_id);
                    let tr_over = check_annex_m_contact(r.region_id, tf + 1.0, Some(tp), true);
                    assert!(!tr_over.allowed, "transient over limit must deny for {}", r.region_id);
                }
                _ => panic!("inconsistent transient tuple for {}", r.region_id),
            }
        }
    }

    #[test]
    fn test_annex_m_unknown_region_and_non_finite_fail_closed() {
        use super::annex_m::check_annex_m_contact;

        let unk = check_annex_m_contact("robot_antenna", 10.0, Some(10.0), false);
        assert!(!unk.allowed);
        assert!(unk.reasons[0].starts_with("UNKNOWN_BODY_REGION"));
        assert!(unk.zero_pl_sil_credit);

        let nan_f = check_annex_m_contact("chest", f64::NAN, Some(50.0), false);
        assert!(!nan_f.allowed);
        assert!(nan_f.reasons[0].starts_with("INVALID_FORCE"));

        let neg_f = check_annex_m_contact("chest", -1.0, Some(50.0), false);
        assert!(!neg_f.allowed);
        assert!(neg_f.reasons[0].starts_with("INVALID_FORCE"));

        let inf_p = check_annex_m_contact("chest", 50.0, Some(f64::INFINITY), false);
        assert!(!inf_p.allowed);
        assert!(inf_p.reasons[0].starts_with("INVALID_PRESSURE"));

        // Case-insensitive lookup works
        let upper = check_annex_m_contact("  CHEST ", 100.0, None, false);
        assert!(upper.allowed);
        assert_eq!(upper.body_region, "chest");
        assert_eq!(upper.force_margin_n, Some(40.0));
    }

    #[test]
    fn test_spoc_authority_matrix_fail_closed() {
        use super::spoc::check_spoc_authority;

        // Exclusive hardware holders deny all software requesters
        for holder in ["teach_pendant", "safety_plc", "local_operator"] {
            for req in ["ai_planner", "mcp_client", "ros2_node", "ros2_bridge"] {
                let v = check_spoc_authority(Some(holder), req);
                assert!(!v.allowed, "{holder} must deny {req}");
                assert!(v.reason.starts_with("SPOC_EXCLUSIVE_LOCK"), "{}", v.reason);
                assert!(v.zero_pl_sil_credit);
                assert!(!v.disclaimer.contains('\u{2014}'));
            }
            // Holder itself is allowed
            let self_ok = check_spoc_authority(Some(holder), holder);
            assert!(self_ok.allowed, "{holder} must allow itself");
        }

        // No active holder / released allows valid software requesters
        for req in ["ai_planner", "mcp_client", "ros2_node", "ros2_bridge"] {
            assert!(check_spoc_authority(None, req).allowed);
            assert!(check_spoc_authority(Some("released"), req).allowed);
            assert!(check_spoc_authority(Some("  "), req).allowed);
            assert!(check_spoc_authority(Some(req), req).allowed);
        }

        // Cross-software lease conflict denied
        let conflict = check_spoc_authority(Some("mcp_client"), "ai_planner");
        assert!(!conflict.allowed);
        assert!(conflict.reason.starts_with("SPOC_CONFLICT"));

        // Unknown holder or unknown requester fails closed
        let bad_req = check_spoc_authority(None, "rogue_agent");
        assert!(!bad_req.allowed);
        assert!(bad_req.reason.starts_with("UNKNOWN_SPOC_REQUESTER"));

        let bad_holder = check_spoc_authority(Some("unknown_plc"), "ai_planner");
        assert!(!bad_holder.allowed);
        assert!(bad_holder.reason.starts_with("UNKNOWN_SPOC_HOLDER"));
    }

    #[test]
    fn test_segment_spoc_rbac_preemption_scope_and_fail_closed_matrix() {
        use super::spoc::check_segment_spoc_authority;

        let row3 = "scope://campus-ia/hall-2/pod-a/row-3";
        let row3_bay = "scope://campus-ia/hall-2/pod-a/row-3/rack-a12";
        let row1 = "scope://campus-ia/hall-2/pod-a/row-1";

        // 1. AI/MCP requesters ALWAYS fail closed regardless of scope or lease state
        for (p, r) in [
            ("ai_planner", "teleoperator"),
            ("mcp_client", "safety_officer"),
            ("ai:duckops-agent", "teleoperator"),
            ("mcp:workbench", "commissioning_admin"),
            ("op:alice", "ai_planner"),
            ("op:alice", "mcp_client"),
            ("", "safety_officer"),
        ] {
            let v = check_segment_spoc_authority(
                None,
                None,
                None,
                true,
                false,
                p,
                r,
                row3,
                "observe",
            );
            assert!(!v.allowed, "AI/MCP requester ({p}, {r}) must fail closed");
            assert_eq!(v.code, "SEGMENT_SPOC_AI_DENIED");
            assert!(v.zero_pl_sil_credit);
            assert!(!v.disclaimer.contains('\u{2014}'));
        }

        // 2. RBAC role permissions: viewer can observe and hold, never actuate or preempt
        assert!(
            check_segment_spoc_authority(None, None, None, true, false, "op:viewer1", "viewer", row3, "observe")
                .allowed
        );
        assert!(
            check_segment_spoc_authority(
                Some("op:alice"),
                Some("safety_officer"),
                Some(row3),
                false, // even tampered lease never blocks software HOLD
                false,
                "op:viewer1",
                "viewer",
                row3,
                "hold"
            )
            .allowed
        );
        let viewer_act = check_segment_spoc_authority(
            Some("op:viewer1"),
            Some("viewer"),
            Some(row3),
            true,
            false,
            "op:viewer1",
            "viewer",
            row3,
            "actuate",
        );
        assert!(!viewer_act.allowed);
        assert_eq!(viewer_act.code, "RBAC_PERMISSION_DENIED");

        // 3. Active holder can actuate on leased scope and child scopes, but another operator is denied
        let holder_ok = check_segment_spoc_authority(
            Some("op:alice"),
            Some("teleoperator"),
            Some(row3),
            true,
            false,
            "op:alice",
            "teleoperator",
            row3_bay,
            "actuate",
        );
        assert!(holder_ok.allowed);
        assert_eq!(holder_ok.code, "SEGMENT_SPOC_HELD_BY_REQUESTER");

        let other_denied = check_segment_spoc_authority(
            Some("op:alice"),
            Some("teleoperator"),
            Some(row3),
            true,
            false,
            "op:bob",
            "teleoperator",
            row3_bay,
            "actuate",
        );
        assert!(!other_denied.allowed);
        assert_eq!(other_denied.code, "SEGMENT_SPOC_CONFLICT");

        // Disjoint sibling row-1 is unaffected by row-3 lease (for observe/propose)
        let sibling_obs = check_segment_spoc_authority(
            Some("op:alice"),
            Some("teleoperator"),
            Some(row3),
            true,
            false,
            "op:bob",
            "teleoperator",
            row1,
            "propose",
        );
        assert!(sibling_obs.allowed);
        assert_eq!(sibling_obs.code, "NO_ACTIVE_SEGMENT_SPOC");

        // 4. Supervisor preemption requires strictly higher RBAC rank
        let peer_preempt = check_segment_spoc_authority(
            Some("op:alice"),
            Some("commissioning_admin"),
            Some(row3),
            true,
            false,
            "op:bob",
            "commissioning_admin",
            row3,
            "preempt",
        );
        assert!(!peer_preempt.allowed);
        assert_eq!(peer_preempt.code, "SEGMENT_SPOC_PREEMPT_DENIED");

        let safety_preempt = check_segment_spoc_authority(
            Some("op:alice"),
            Some("commissioning_admin"),
            Some(row3),
            true,
            false,
            "op:chief",
            "safety_officer",
            row3,
            "preempt",
        );
        assert!(safety_preempt.allowed);
        assert_eq!(safety_preempt.code, "SEGMENT_SPOC_PREEMPT_ALLOWED");

        // 5. Invalid/tampered signature fails closed on overlapping scope
        let bad_sig = check_segment_spoc_authority(
            Some("op:alice"),
            Some("teleoperator"),
            Some(row3),
            false,
            false,
            "op:alice",
            "teleoperator",
            row3_bay,
            "actuate",
        );
        assert!(!bad_sig.allowed);
        assert_eq!(bad_sig.code, "SEGMENT_SPOC_INVALID_SIGNATURE");

        // 6. Expired lease fails closed for actuation
        let expired = check_segment_spoc_authority(
            Some("op:alice"),
            Some("teleoperator"),
            Some(row3),
            true,
            true,
            "op:alice",
            "teleoperator",
            row3,
            "actuate",
        );
        assert!(!expired.allowed);
        assert_eq!(expired.code, "SEGMENT_SPOC_LEASE_EXPIRED");

        // 7. Malformed scope URI fails closed
        let bad_scope = check_segment_spoc_authority(
            None,
            None,
            None,
            true,
            false,
            "op:alice",
            "teleoperator",
            "scope://campus-ia/../secret",
            "observe",
        );
        assert!(!bad_scope.allowed);
        assert_eq!(bad_scope.code, "INVALID_SCOPE_URI");

        // 8. RBAC self-escalation on own lease MUST fail closed (signed lease role caps authority)
        let esc_lockout = check_segment_spoc_authority(
            Some("op:alice"),
            Some("teleoperator"),
            Some(row3),
            true,
            false,
            "op:alice",
            "safety_officer",
            row3_bay,
            "safety_lockout",
        );
        assert!(!esc_lockout.allowed);
        assert_eq!(esc_lockout.code, "RBAC_PERMISSION_DENIED");

        let esc_comm = check_segment_spoc_authority(
            Some("op:alice"),
            Some("teleoperator"),
            Some(row3),
            true,
            false,
            "op:alice",
            "commissioning_admin",
            row3,
            "commission",
        );
        assert!(!esc_comm.allowed);
        assert_eq!(esc_comm.code, "RBAC_PERMISSION_DENIED");

        let esc_role_only = check_segment_spoc_authority(
            Some("op:alice"),
            Some("teleoperator"),
            Some(row3),
            true,
            false,
            "op:alice",
            "safety_officer",
            row3,
            "actuate",
        );
        assert!(!esc_role_only.allowed);
        assert_eq!(esc_role_only.code, "RBAC_PERMISSION_DENIED");

        // Downward/same-rank read-only observe by holder stays allowed
        let down_obs = check_segment_spoc_authority(
            Some("op:alice"),
            Some("teleoperator"),
            Some(row3),
            true,
            false,
            "op:alice",
            "viewer",
            row3_bay,
            "observe",
        );
        assert!(down_obs.allowed);
        assert_eq!(down_obs.code, "SEGMENT_SPOC_HELD_BY_REQUESTER");
    }
}
