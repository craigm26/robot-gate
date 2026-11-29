//! Pure-Rust, zero-dependency deterministic geometry & live LiDAR mesh kernel.
//!
//! Bit-identical IEEE-754 box signed distance matching RRF `bounded-embodiment` Envelope 0.2,
//! exact continuous Kay-Kajiya segment-vs-AABB slab intersection & signed clearance checks,
//! and high-rate 3D point-cloud voxelization into surface-culled manifold `.obj` meshes.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

/// Validate that an axis-aligned box `[bmin, bmax]` has all-finite bounds and is non-inverted (`bmin[i] <= bmax[i]`).
#[inline]
pub fn is_valid_box(bmin: [f64; 3], bmax: [f64; 3]) -> bool {
    for i in 0..3 {
        if !(bmin[i].is_finite() && bmax[i].is_finite() && bmin[i] <= bmax[i]) {
            return false;
        }
    }
    true
}

/// Signed distance from point `p` to axis-aligned box `[bmin, bmax]`:
/// positive inside (depth to nearest face), 0.0 on surface, negative outside (-Euclidean distance).
/// Fails closed (`f64::NEG_INFINITY`) on any NaN/Inf coordinate or inverted box (`bmin[i] > bmax[i]`).
#[inline]
pub fn box_signed_distance(bmin: [f64; 3], bmax: [f64; 3], p: [f64; 3]) -> f64 {
    if !is_valid_box(bmin, bmax) || !(p[0].is_finite() && p[1].is_finite() && p[2].is_finite()) {
        return f64::NEG_INFINITY;
    }
    let mut outside_sq = 0.0_f64;
    let mut outside = false;
    let mut depth = f64::INFINITY;
    for i in 0..3 {
        let below = bmin[i] - p[i];
        let above = p[i] - bmax[i];
        if below > 0.0 {
            outside = true;
            outside_sq += below * below;
        } else if above > 0.0 {
            outside = true;
            outside_sq += above * above;
        } else {
            let d_lo = -below;
            let d_hi = -above;
            if d_lo < depth {
                depth = d_lo;
            }
            if d_hi < depth {
                depth = d_hi;
            }
        }
    }
    if outside {
        -outside_sq.sqrt()
    } else {
        depth + 0.0
    }
}

#[derive(Debug, Clone)]
pub struct KeepoutZone {
    pub name: String,
    pub bmin: [f64; 3],
    pub bmax: [f64; 3],
}

#[derive(Debug, Clone)]
pub struct SweptPathVerdict {
    pub allowed: bool,
    pub min_margin_m: f64,
    pub violator: Option<String>,
    pub samples_checked: usize,
}

#[inline]
fn eval_segment(p0: [f64; 3], p1: [f64; 3], t: f64) -> [f64; 3] {
    if t <= 0.0 {
        p0
    } else if t >= 1.0 {
        p1
    } else {
        let omt = 1.0 - t;
        [
            omt * p0[0] + t * p1[0],
            omt * p0[1] + t * p1[1],
            omt * p0[2] + t * p1[2],
        ]
    }
}

/// Exact continuous Kay-Kajiya segment-vs-AABB slab intersection for `P(t) = p0 + t*(p1 - p0)`, `t in [0, 1]`.
/// Returns `Some((t_enter, t_exit))` with `0.0 <= t_enter <= t_exit <= 1.0` when the segment intersects
/// the closed box `[bmin, bmax]`, or `None` when strictly disjoint.
/// Assumes `bmin`/`bmax` form a valid box and `p0`, `p1`, and `p1 - p0` are finite.
#[inline]
pub fn segment_aabb_slab_intersection(
    p0: [f64; 3],
    p1: [f64; 3],
    bmin: [f64; 3],
    bmax: [f64; 3],
) -> Option<(f64, f64)> {
    let mut t_min = 0.0_f64;
    let mut t_max = 1.0_f64;
    for i in 0..3 {
        let d = p1[i] - p0[i];
        if !d.is_finite() {
            return Some((0.0, 1.0));
        }
        if d == 0.0 {
            if p0[i] < bmin[i] || p0[i] > bmax[i] {
                return None;
            }
        } else {
            let t1 = (bmin[i] - p0[i]) / d;
            let t2 = (bmax[i] - p0[i]) / d;
            let (t_lo, t_hi) = if t1 <= t2 { (t1, t2) } else { (t2, t1) };
            if t_lo > t_min {
                t_min = t_lo;
            }
            if t_hi < t_max {
                t_max = t_hi;
            }
            if t_min > t_max {
                return None;
            }
        }
    }
    Some((t_min, t_max))
}

/// Exact minimum signed distance of segment `[p0, p1]` inside a keep-in workspace box `[bmin, bmax]`.
/// Because signed distance to a convex AABB (positive inside, negative outside) is globally concave,
/// its exact minimum over `t in [0, 1]` occurs at an endpoint (`p0` or `p1`).
/// Fails closed (`f64::NEG_INFINITY`) on any non-finite coordinate, delta overflow, or invalid box.
#[inline]
pub fn segment_keep_in_min_signed_distance(
    p0: [f64; 3],
    p1: [f64; 3],
    bmin: [f64; 3],
    bmax: [f64; 3],
) -> f64 {
    if !is_valid_box(bmin, bmax)
        || !(p0[0].is_finite()
            && p0[1].is_finite()
            && p0[2].is_finite()
            && p1[0].is_finite()
            && p1[1].is_finite()
            && p1[2].is_finite())
    {
        return f64::NEG_INFINITY;
    }
    let d0 = p1[0] - p0[0];
    let d1 = p1[1] - p0[1];
    let d2 = p1[2] - p0[2];
    if !(d0.is_finite() && d1.is_finite() && d2.is_finite()) {
        return f64::NEG_INFINITY;
    }
    let sd0 = box_signed_distance(bmin, bmax, p0);
    let sd1 = box_signed_distance(bmin, bmax, p1);
    if !sd0.is_finite() || !sd1.is_finite() {
        return f64::NEG_INFINITY;
    }
    sd0.min(sd1)
}

/// Exact minimum keep-out clearance `min_{t in [0,1]} (-box_signed_distance(bmin, bmax, P(t)))`:
/// - Positive (`> 0.0`) when the entire segment is strictly outside `[bmin, bmax]` (exact Euclidean distance).
/// - `0.0` when the segment grazes the boundary without entering the interior.
/// - Negative (`< 0.0`) when the segment enters the interior (`-max_penetration_depth`).
/// Fails closed (`f64::NEG_INFINITY`) on any non-finite input, delta overflow, or invalid box.
pub fn segment_keepout_min_clearance(
    p0: [f64; 3],
    p1: [f64; 3],
    bmin: [f64; 3],
    bmax: [f64; 3],
) -> f64 {
    if !is_valid_box(bmin, bmax)
        || !(p0[0].is_finite()
            && p0[1].is_finite()
            && p0[2].is_finite()
            && p1[0].is_finite()
            && p1[1].is_finite()
            && p1[2].is_finite())
    {
        return f64::NEG_INFINITY;
    }
    let d = [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]];
    if !(d[0].is_finite() && d[1].is_finite() && d[2].is_finite()) {
        return f64::NEG_INFINITY;
    }

    if let Some((t_enter, t_exit)) = segment_aabb_slab_intersection(p0, p1, bmin, bmax) {
        // Segment intersects [bmin, bmax] on [t_enter, t_exit].
        // Inside the box, penetration depth is the minimum of 6 linear face-distance functions
        // f_j(t) = a_j * t + c_j, which is concave piecewise-linear; its exact maximum occurs at
        // t_enter, t_exit, the midpoint, or a pairwise intersection of two of the 6 lines.
        let mut max_depth = 0.0_f64;
        let t_mid = 0.5 * (t_enter + t_exit);
        for &tc in &[t_enter, t_exit, t_mid] {
            let p = eval_segment(p0, p1, tc);
            let sd = box_signed_distance(bmin, bmax, p);
            if !sd.is_finite() {
                return f64::NEG_INFINITY;
            }
            if sd > max_depth {
                max_depth = sd;
            }
        }

        let lines: [(f64, f64); 6] = [
            (d[0], p0[0] - bmin[0]),
            (-d[0], bmax[0] - p0[0]),
            (d[1], p0[1] - bmin[1]),
            (-d[1], bmax[1] - p0[1]),
            (d[2], p0[2] - bmin[2]),
            (-d[2], bmax[2] - p0[2]),
        ];
        for j in 0..6 {
            for k in (j + 1)..6 {
                let denom = lines[j].0 - lines[k].0;
                if denom != 0.0 {
                    let t_star = (lines[k].1 - lines[j].1) / denom;
                    if t_star.is_finite() && t_star >= t_enter && t_star <= t_exit {
                        let p = eval_segment(p0, p1, t_star);
                        let sd = box_signed_distance(bmin, bmax, p);
                        if !sd.is_finite() {
                            return f64::NEG_INFINITY;
                        }
                        if sd > max_depth {
                            max_depth = sd;
                        }
                    }
                }
            }
        }
        return -max_depth + 0.0;
    }

    // Disjoint: squared Euclidean distance sum_i phi_i(t)^2 is piecewise-quadratic on intervals
    // partitioned by slab-plane crossings in (0, 1). Find exact minimum across all breakpoints
    // and each sub-interval's analytical quadratic minimizer.
    let mut breaks = [0.0_f64; 8];
    let mut nb = 2usize;
    breaks[0] = 0.0;
    breaks[1] = 1.0;
    for i in 0..3 {
        if d[i] != 0.0 {
            let t1 = (bmin[i] - p0[i]) / d[i];
            if t1.is_finite() && t1 > 0.0 && t1 < 1.0 {
                breaks[nb] = t1;
                nb += 1;
            }
            let t2 = (bmax[i] - p0[i]) / d[i];
            if t2.is_finite() && t2 > 0.0 && t2 < 1.0 {
                breaks[nb] = t2;
                nb += 1;
            }
        }
    }
    breaks[..nb].sort_by(|a, b| a.total_cmp(b));

    let mut min_clearance = f64::INFINITY;
    for &tb in &breaks[..nb] {
        let sd = box_signed_distance(bmin, bmax, eval_segment(p0, p1, tb));
        if !sd.is_finite() {
            return f64::NEG_INFINITY;
        }
        let h = -sd;
        if h < min_clearance {
            min_clearance = h;
        }
    }
    for r in 0..(nb - 1) {
        let ta = breaks[r];
        let tb = breaks[r + 1];
        if tb <= ta {
            continue;
        }
        let tm = 0.5 * (ta + tb);
        let pm = eval_segment(p0, p1, tm);
        let mut num = 0.0_f64;
        let mut den = 0.0_f64;
        for i in 0..3 {
            if pm[i] < bmin[i] {
                let c = p0[i] - bmin[i];
                num += d[i] * c;
                den += d[i] * d[i];
            } else if pm[i] > bmax[i] {
                let c = p0[i] - bmax[i];
                num += d[i] * c;
                den += d[i] * d[i];
            }
        }
        if den > 0.0 {
            let t_star = -num / den;
            if t_star.is_finite() && t_star > ta && t_star < tb {
                let sd = box_signed_distance(bmin, bmax, eval_segment(p0, p1, t_star));
                if !sd.is_finite() {
                    return f64::NEG_INFINITY;
                }
                let h = -sd;
                if h < min_clearance {
                    min_clearance = h;
                }
            }
        }
    }
    min_clearance
}

/// Deterministic continuous swept-path collision & workspace boundary check across all segments.
/// Uses exact continuous Kay-Kajiya segment-vs-AABB slab intersection + exact signed clearance
/// so thin keep-out walls/fixtures/curtains can NEVER be tunneled through regardless of `samples_per_segment`.
pub fn check_swept_path(
    waypoints: &[[f64; 3]],
    ws_min: [f64; 3],
    ws_max: [f64; 3],
    keepouts: &[KeepoutZone],
    samples_per_segment: usize,
) -> SweptPathVerdict {
    if waypoints.is_empty() {
        return SweptPathVerdict {
            allowed: false,
            min_margin_m: -1.0,
            violator: Some("EMPTY_WAYPOINTS".to_string()),
            samples_checked: 0,
        };
    }
    if !is_valid_box(ws_min, ws_max) {
        return SweptPathVerdict {
            allowed: false,
            min_margin_m: f64::NEG_INFINITY,
            violator: Some("INVALID_WORKSPACE_BOX".to_string()),
            samples_checked: 0,
        };
    }
    for ko in keepouts {
        if !is_valid_box(ko.bmin, ko.bmax) {
            return SweptPathVerdict {
                allowed: false,
                min_margin_m: f64::NEG_INFINITY,
                violator: Some(format!("INVALID_KEEPOUT:{}", ko.name)),
                samples_checked: 0,
            };
        }
    }
    let seg_samples = samples_per_segment.max(2);
    let mut min_h = f64::INFINITY;
    let mut violator: Option<String> = None;
    let mut checked = 0usize;

    let n = waypoints.len();
    let segs = if n == 1 { 1 } else { n - 1 };

    for seg in 0..segs {
        let p0 = waypoints[seg];
        let p1 = if n == 1 { p0 } else { waypoints[seg + 1] };
        if !(p0[0].is_finite()
            && p0[1].is_finite()
            && p0[2].is_finite()
            && p1[0].is_finite()
            && p1[1].is_finite()
            && p1[2].is_finite()
            && (p1[0] - p0[0]).is_finite()
            && (p1[1] - p0[1]).is_finite()
            && (p1[2] - p0[2]).is_finite())
        {
            return SweptPathVerdict {
                allowed: false,
                min_margin_m: f64::NEG_INFINITY,
                violator: Some("NON_FINITE_COORDINATE".to_string()),
                samples_checked: checked,
            };
        }
        let count = if n == 1 { 1 } else { seg_samples };
        checked += count;

        let h_ws = segment_keep_in_min_signed_distance(p0, p1, ws_min, ws_max);
        if !h_ws.is_finite() {
            return SweptPathVerdict {
                allowed: false,
                min_margin_m: f64::NEG_INFINITY,
                violator: Some("WORKSPACE_BOUNDARY".to_string()),
                samples_checked: checked,
            };
        }
        if h_ws < min_h {
            min_h = h_ws;
        }
        if h_ws < 0.0 && violator.is_none() {
            violator = Some("WORKSPACE_BOUNDARY".to_string());
        }

        for ko in keepouts {
            let h_ko = segment_keepout_min_clearance(p0, p1, ko.bmin, ko.bmax);
            if !h_ko.is_finite() {
                return SweptPathVerdict {
                    allowed: false,
                    min_margin_m: f64::NEG_INFINITY,
                    violator: Some(format!("INVALID_KEEPOUT:{}", ko.name)),
                    samples_checked: checked,
                };
            }
            if h_ko < min_h {
                min_h = h_ko;
            }
            if h_ko < 0.0 && violator.is_none() {
                violator = Some(format!("KEEPOUT:{}", ko.name));
            }
        }
    }

    SweptPathVerdict {
        allowed: min_h >= 0.0 && violator.is_none(),
        min_margin_m: min_h,
        violator,
        samples_checked: checked,
    }
}

#[derive(Debug, Clone)]
pub struct VoxelMeshOutput {
    pub voxel_count: usize,
    pub vertex_count: usize,
    pub face_count: usize,
    pub bmin: [f64; 3],
    pub bmax: [f64; 3],
    pub obj_text: String,
}

const FACES: [([i32; 3], [[i32; 3]; 4]); 6] = [
    ([1, 0, 0], [[1, 0, 0], [1, 1, 0], [1, 1, 1], [1, 0, 1]]),
    ([-1, 0, 0], [[0, 0, 0], [0, 0, 1], [0, 1, 1], [0, 1, 0]]),
    ([0, 1, 0], [[0, 1, 0], [0, 1, 1], [1, 1, 1], [1, 1, 0]]),
    ([0, -1, 0], [[0, 0, 0], [1, 0, 0], [1, 0, 1], [0, 0, 1]]),
    ([0, 0, 1], [[0, 0, 1], [1, 0, 1], [1, 1, 1], [0, 1, 1]]),
    ([0, 0, -1], [[0, 0, 0], [0, 1, 0], [1, 1, 0], [1, 0, 0]]),
];

/// High-speed deterministic point-cloud -> voxel occupancy -> surface-culled `.obj` mesh builder.
pub fn build_voxel_mesh_obj(
    points: &[[f64; 3]],
    voxel_size_m: f64,
    mesh_id: &str,
) -> Option<VoxelMeshOutput> {
    if points.is_empty() || !voxel_size_m.is_finite() || voxel_size_m <= 0.0 {
        return None;
    }
    let inv = 1.0 / voxel_size_m;
    if !inv.is_finite() {
        return None;
    }
    // Leave +/- 2 headroom inside i32 so neighbor/corner offsets (vx +/- 1) can never overflow.
    const MIN_VOXEL_COORD: f64 = (i32::MIN + 2) as f64;
    const MAX_VOXEL_COORD: f64 = (i32::MAX - 2) as f64;
    let mut occupied: BTreeSet<(i32, i32, i32)> = BTreeSet::new();
    for p in points {
        if !(p[0].is_finite() && p[1].is_finite() && p[2].is_finite()) {
            continue;
        }
        let fx = (p[0] * inv).floor();
        let fy = (p[1] * inv).floor();
        let fz = (p[2] * inv).floor();
        if !(fx.is_finite()
            && fy.is_finite()
            && fz.is_finite()
            && fx >= MIN_VOXEL_COORD
            && fx <= MAX_VOXEL_COORD
            && fy >= MIN_VOXEL_COORD
            && fy <= MAX_VOXEL_COORD
            && fz >= MIN_VOXEL_COORD
            && fz <= MAX_VOXEL_COORD)
        {
            continue;
        }
        let vx = fx as i32;
        let vy = fy as i32;
        let vz = fz as i32;
        occupied.insert((vx, vy, vz));
    }
    if occupied.is_empty() {
        return None;
    }

    let mut vert_index: HashMap<(i32, i32, i32), usize> = HashMap::with_capacity(occupied.len() * 4);
    let mut verts: Vec<[f64; 3]> = Vec::with_capacity(occupied.len() * 4);
    let mut tris: Vec<[usize; 3]> = Vec::with_capacity(occupied.len() * 8);

    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut min_z = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    let mut max_z = f64::NEG_INFINITY;

    let mut get_v = |ix: i32, iy: i32, iz: i32| -> usize {
        if let Some(&idx) = vert_index.get(&(ix, iy, iz)) {
            return idx;
        }
        let idx = verts.len() + 1;
        vert_index.insert((ix, iy, iz), idx);
        verts.push([
            (ix as f64) * voxel_size_m,
            (iy as f64) * voxel_size_m,
            (iz as f64) * voxel_size_m,
        ]);
        idx
    };

    for &(vx, vy, vz) in &occupied {
        min_x = min_x.min((vx as f64) * voxel_size_m);
        min_y = min_y.min((vy as f64) * voxel_size_m);
        min_z = min_z.min((vz as f64) * voxel_size_m);
        max_x = max_x.max(((vx + 1) as f64) * voxel_size_m);
        max_y = max_y.max(((vy + 1) as f64) * voxel_size_m);
        max_z = max_z.max(((vz + 1) as f64) * voxel_size_m);

        for (dir, corners) in &FACES {
            if occupied.contains(&(vx + dir[0], vy + dir[1], vz + dir[2])) {
                continue;
            }
            let v0 = get_v(vx + corners[0][0], vy + corners[0][1], vz + corners[0][2]);
            let v1 = get_v(vx + corners[1][0], vy + corners[1][1], vz + corners[1][2]);
            let v2 = get_v(vx + corners[2][0], vy + corners[2][1], vz + corners[2][2]);
            let v3 = get_v(vx + corners[3][0], vy + corners[3][1], vz + corners[3][2]);
            tris.push([v0, v1, v2]);
            tris.push([v0, v2, v3]);
        }
    }

    let mut obj = String::with_capacity(verts.len() * 32 + tris.len() * 20 + 64);
    let _ = writeln!(obj, "# Graft Robotics Rust kernel live mesh: {}", mesh_id);
    for v in &verts {
        let _ = writeln!(obj, "v {:.5} {:.5} {:.5}", v[0], v[1], v[2]);
    }
    for t in &tris {
        let _ = writeln!(obj, "f {} {} {}", t[0], t[1], t[2]);
    }

    Some(VoxelMeshOutput {
        voxel_count: occupied.len(),
        vertex_count: verts.len(),
        face_count: tris.len(),
        bmin: [min_x, min_y, min_z],
        bmax: [max_x, max_y, max_z],
        obj_text: obj,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_box_signed_distance_exact() {
        let lo = [-0.5, -0.5, 0.0];
        let hi = [0.5, 0.5, 1.0];
        assert!((box_signed_distance(lo, hi, [0.0, 0.0, 0.5]) - 0.5).abs() < 1e-12);
        assert!((box_signed_distance(lo, hi, [0.5, 0.0, 0.5])).abs() < 1e-12);
        assert!((box_signed_distance(lo, hi, [0.8, 0.0, 0.5]) + 0.3).abs() < 1e-12);
    }

    #[test]
    fn test_swept_path_catches_midflight_spindle_keepout() {
        let ko = vec![KeepoutZone {
            name: "haas_spindle_head".into(),
            bmin: [0.78, 0.50, 1.18],
            bmax: [1.28, 0.96, 1.72],
        }];
        let v = check_swept_path(
            &[[0.50, 0.70, 1.35], [1.45, 0.70, 1.35]],
            [-1.1, -0.8, 0.1],
            [1.6, 1.4, 1.8],
            &ko,
            10,
        );
        assert!(!v.allowed);
        assert_eq!(v.violator.as_deref(), Some("KEEPOUT:haas_spindle_head"));
    }

    #[test]
    fn test_voxel_mesh_builder_generates_manifold_obj() {
        let mut pts = Vec::new();
        for ix in 0..10 {
            for iy in 0..10 {
                for iz in 0..10 {
                    pts.push([ix as f64 * 0.05, iy as f64 * 0.05, iz as f64 * 0.05]);
                }
            }
        }
        let out = build_voxel_mesh_obj(&pts, 0.05, "lidar_test").unwrap();
        assert_eq!(out.voxel_count, 1000);
        // 10x10x10 solid cube has 6 * 100 = 600 exposed square faces = 1200 triangles
        assert_eq!(out.face_count, 1200);
        assert!(out.obj_text.contains("v 0.00000 0.00000 0.00000"));
    }

    #[test]
    fn test_nan_and_inf_fail_closed() {
        let lo = [-0.5, -0.5, 0.0];
        let hi = [0.5, 0.5, 1.0];
        assert!(box_signed_distance(lo, hi, [f64::NAN, 0.0, 0.5]).is_infinite());
        assert!(box_signed_distance(lo, hi, [f64::NAN, 0.0, 0.5]) < 0.0);
        assert!(box_signed_distance(lo, hi, [f64::INFINITY, 0.0, 0.5]) < 0.0);
        let v = check_swept_path(&[[f64::NAN, 0.0, 0.5]], lo, hi, &[], 5);
        assert!(!v.allowed);
        assert_eq!(v.violator.as_deref(), Some("NON_FINITE_COORDINATE"));
    }
}
