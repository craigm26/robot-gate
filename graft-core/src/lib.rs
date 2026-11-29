//! Graft Robotics Rust Hot-Path Kernel (`graft_core`).
//!
//! Compiles both as a native Rust library (used by `graft-watchdog`) and as a
//! zero-overhead Python extension module via PyO3 + maturin (`--features python`).

pub mod kernel;

#[cfg(feature = "python")]
use pyo3::prelude::*;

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
#[pymodule]
fn graft_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(verify_json, m)?)?;
    m.add_function(wrap_pyfunction!(box_signed_distance, m)?)?;
    m.add_function(wrap_pyfunction!(check_swept_path, m)?)?;
    m.add_function(wrap_pyfunction!(build_voxel_mesh_obj, m)?)?;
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
}
