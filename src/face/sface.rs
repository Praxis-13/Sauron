//! SFace recognition, matching OpenCV 4.10's `cv::FaceRecognizerSF`:
//! 5-point similarity alignment to 112x112, then a 128-value fingerprint.
use super::{yunet::Face, Gray};
use tract_onnx::prelude::*;

pub const SIZE: usize = 112;
/// Where SFace expects the eyes, nose tip and mouth corners.
const TEMPLATE: [[f32; 2]; 5] = [
    [38.2946, 51.6963],
    [73.5318, 51.5014],
    [56.0252, 71.7366],
    [41.5493, 92.3655],
    [70.7299, 92.2041],
];
const TEMPLATE_MEAN: [f32; 2] = [56.0262, 71.9008];

/// Singular value decomposition of a 2x2 matrix: (U, singular values, V^T),
/// singular values non-negative and in descending order.
fn svd2(a: [[f64; 2]; 2]) -> ([[f64; 2]; 2], [f64; 2], [[f64; 2]; 2]) {
    let e = (a[0][0] + a[1][1]) / 2.;
    let f = (a[0][0] - a[1][1]) / 2.;
    let g = (a[1][0] + a[0][1]) / 2.;
    let h = (a[1][0] - a[0][1]) / 2.;
    let q = (e * e + h * h).sqrt();
    let r = (f * f + g * g).sqrt();
    let (a1, a2) = (g.atan2(f), h.atan2(e));
    let (theta, phi) = ((a2 - a1) / 2., (a2 + a1) / 2.);
    let rot = |t: f64| [[t.cos(), -t.sin()], [t.sin(), t.cos()]];
    let mut u = rot(phi);
    let (sx, mut sy) = (q + r, q - r);
    if sy < 0. {
        sy = -sy;
        u[0][1] = -u[0][1];
        u[1][1] = -u[1][1];
    }
    (u, [sx, sy], rot(theta))
}

fn mul2(a: [[f64; 2]; 2], b: [[f64; 2]; 2]) -> [[f64; 2]; 2] {
    [
        [
            a[0][0] * b[0][0] + a[0][1] * b[1][0],
            a[0][0] * b[0][1] + a[0][1] * b[1][1],
        ],
        [
            a[1][0] * b[0][0] + a[1][1] * b[1][0],
            a[1][0] * b[0][1] + a[1][1] * b[1][1],
        ],
    ]
}

/// The 2x3 transform mapping detected landmarks onto the template
/// (OpenCV's `getSimilarityTransformMatrix`, same precision choices).
pub fn similarity_transform(src: &[[f32; 2]; 5]) -> [[f64; 3]; 2] {
    let mean = [0, 1].map(|i| (src[0][i] + src[1][i] + src[2][i] + src[3][i] + src[4][i]) / 5.);
    let s: Vec<[f32; 2]> = src
        .iter()
        .map(|p| [p[0] - mean[0], p[1] - mean[1]])
        .collect();
    let d: Vec<[f32; 2]> = TEMPLATE
        .iter()
        .map(|p| [p[0] - TEMPLATE_MEAN[0], p[1] - TEMPLATE_MEAN[1]])
        .collect();
    let cov = |i: usize, j: usize| (0..5).map(|k| (d[k][i] * s[k][j]) as f64).sum::<f64>() / 5.;
    let a = [[cov(0, 0), cov(0, 1)], [cov(1, 0), cov(1, 1)]];
    let mut dd = [1f64, 1.];
    if a[0][0] * a[1][1] - a[0][1] * a[1][0] < 0. {
        dd[1] = -1.;
    }
    let (u, sv, vt) = svd2(a);
    let tol = sv[0].max(sv[1]) * 2. * f32::MIN_POSITIVE as f64;
    let rank = sv.iter().filter(|&&v| v > tol).count();
    let det = |m: [[f64; 2]; 2]| m[0][0] * m[1][1] - m[0][1] * m[1][0];
    let t = if rank == 1 && det(u) * det(vt) > 0. {
        mul2(u, vt)
    } else if rank == 1 {
        mul2(u, mul2([[dd[0], 0.], [0., -1.]], vt))
    } else {
        mul2(u, mul2([[dd[0], 0.], [0., dd[1]]], vt))
    };
    let var: f64 = (0..5)
        .map(|k| (s[k][0] * s[k][0]) as f64 + (s[k][1] * s[k][1]) as f64)
        .sum::<f64>()
        / 5.;
    let scale = 1. / var * (sv[0] * dd[0] + sv[1] * dd[1]);
    let (mx, my) = (mean[0] as f64, mean[1] as f64);
    let ts = [t[0][0] * mx + t[0][1] * my, t[1][0] * mx + t[1][1] * my];
    [
        [
            t[0][0] * scale,
            t[0][1] * scale,
            TEMPLATE_MEAN[0] as f64 - scale * ts[0],
        ],
        [
            t[1][0] * scale,
            t[1][1] * scale,
            TEMPLATE_MEAN[1] as f64 - scale * ts[1],
        ],
    ]
}

fn round_even64(x: f64) -> i64 {
    let floor = x.floor();
    let diff = x - floor;
    (if diff > 0.5 || (diff == 0.5 && floor % 2. != 0.) {
        floor + 1.
    } else {
        floor
    }) as i64
}

/// `cv::warpAffine(src, dst, m, (112, 112), INTER_LINEAR)` with a zero border,
/// using OpenCV's fixed-point coordinates (1/32 pixel) and integer weights.
pub fn warp_affine(src: &Gray, m: &[[f64; 3]; 2]) -> Gray {
    const AB_BITS: i64 = 10;
    const AB_SCALE: f64 = 1024.;
    const INTER_BITS: i64 = 5;
    const ROUND_DELTA: i64 = 16; // AB_SCALE / 32 / 2
                                 // Invert the forward transform, as warpAffine does without WARP_INVERSE_MAP.
    let det = m[0][0] * m[1][1] - m[0][1] * m[1][0];
    let det = if det != 0. { 1. / det } else { 0. };
    let (a11, a22) = (m[1][1] * det, m[0][0] * det);
    let (a12, a21) = (-m[0][1] * det, -m[1][0] * det);
    let b1 = -a11 * m[0][2] - a12 * m[1][2];
    let b2 = -a21 * m[0][2] - a22 * m[1][2];
    let inv = [a11, a12, b1, a21, a22, b2];

    let pixel = |x: i64, y: i64| -> i64 {
        if x >= 0 && y >= 0 && (x as usize) < src.width && (y as usize) < src.height {
            src.at(x as usize, y as usize) as i64
        } else {
            0
        }
    };
    let adelta: Vec<i64> = (0..SIZE)
        .map(|x| round_even64(inv[0] * x as f64 * AB_SCALE))
        .collect();
    let bdelta: Vec<i64> = (0..SIZE)
        .map(|x| round_even64(inv[3] * x as f64 * AB_SCALE))
        .collect();
    let mut out = vec![0u8; SIZE * SIZE];
    for y in 0..SIZE {
        let x0 = round_even64((inv[1] * y as f64 + inv[2]) * AB_SCALE) + ROUND_DELTA;
        let y0 = round_even64((inv[4] * y as f64 + inv[5]) * AB_SCALE) + ROUND_DELTA;
        for x in 0..SIZE {
            let xx = (x0 + adelta[x]) >> (AB_BITS - INTER_BITS);
            let yy = (y0 + bdelta[x]) >> (AB_BITS - INTER_BITS);
            let (ix, iy) = (xx >> INTER_BITS, yy >> INTER_BITS);
            let (fx, fy) = (xx & 31, yy & 31);
            // Bilinear weights scaled to 1 << 15; exact integers with 1/32 steps.
            let w = [
                (32 - fx) * (32 - fy) * 32,
                fx * (32 - fy) * 32,
                (32 - fx) * fy * 32,
                fx * fy * 32,
            ];
            let sum = pixel(ix, iy) * w[0]
                + pixel(ix + 1, iy) * w[1]
                + pixel(ix, iy + 1) * w[2]
                + pixel(ix + 1, iy + 1) * w[3];
            out[y * SIZE + x] = ((sum + (1 << 14)) >> 15).clamp(0, 255) as u8;
        }
    }
    Gray::new(SIZE, SIZE, out)
}

pub fn align(frame: &Gray, face: &Face) -> Gray {
    warp_affine(frame, &similarity_transform(&face.landmarks))
}

pub struct Recognizer {
    plan: TypedRunnableModel<TypedModel>,
}

impl Recognizer {
    pub fn load(model: &[u8]) -> Result<Self, String> {
        let plan = super::load_model(model, [1, 3, SIZE, SIZE], None)
            .map_err(|e| format!("Cannot load the face recognition model: {e:#}"))?;
        Ok(Self { plan })
    }

    /// The raw 128-value fingerprint of an aligned face (three identical channels).
    pub fn embed(&self, aligned: &Gray) -> Result<Vec<f32>, String> {
        let plane: Vec<f32> = aligned.data.iter().map(|&v| v as f32).collect();
        let blob = [plane.as_slice(), &plane, &plane].concat();
        let input = tract_ndarray::Array4::from_shape_vec((1, 3, SIZE, SIZE), blob)
            .map_err(|e| e.to_string())?;
        let out = self
            .plan
            .run(tvec!(Tensor::from(input).into()))
            .map_err(|e| format!("Face recognition failed: {e}"))?;
        Ok(out[0]
            .as_slice::<f32>()
            .map_err(|e| e.to_string())?
            .to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svd_rebuilds_the_matrix_with_sorted_singular_values() {
        for a in [
            [[3., 1.], [-2., 4.]],
            [[0.5, -7.], [2., 0.1]],
            [[1., 2.], [2., 4.]],
            [[-1., 0.], [0., 3.]],
        ] {
            let (u, s, vt) = svd2(a);
            assert!(s[0] >= s[1] && s[1] >= 0.);
            let r = mul2(mul2(u, [[s[0], 0.], [0., s[1]]]), vt);
            for i in 0..2 {
                for j in 0..2 {
                    assert!((r[i][j] - a[i][j]).abs() < 1e-9, "{a:?} -> {r:?}");
                }
            }
        }
    }

    #[test]
    fn template_landmarks_map_onto_themselves() {
        let m = similarity_transform(&TEMPLATE);
        assert!((m[0][0] - 1.).abs() < 1e-4 && (m[1][1] - 1.).abs() < 1e-4);
        assert!(m[0][1].abs() < 1e-4 && m[1][0].abs() < 1e-4);
        assert!(m[0][2].abs() < 1e-3 && m[1][2].abs() < 1e-3);
    }

    #[test]
    fn scaled_and_shifted_landmarks_are_undone() {
        // Landmarks at twice the size, 100 px right and 50 px down.
        let src = TEMPLATE.map(|p| [p[0] * 2. + 100., p[1] * 2. + 50.]);
        let m = similarity_transform(&src);
        for (p, q) in src.iter().zip(TEMPLATE.iter()) {
            let x = m[0][0] * p[0] as f64 + m[0][1] * p[1] as f64 + m[0][2];
            let y = m[1][0] * p[0] as f64 + m[1][1] * p[1] as f64 + m[1][2];
            assert!((x - q[0] as f64).abs() < 1e-3 && (y - q[1] as f64).abs() < 1e-3);
        }
    }

    #[test]
    fn alignment_matches_opencv_align_crop() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/face");
        let src = Gray::read_pgm(&dir.join("align-in-160x120.pgm")).unwrap();
        let expected = Gray::read_pgm(&dir.join("align-opencv-112.pgm")).unwrap();
        let face = Face {
            bbox: [40., 20., 90., 100.],
            landmarks: [
                [70.3, 50.2],
                [104.6, 56.1],
                [85.1, 72.8],
                [66.4, 90.7],
                [98.2, 95.9],
            ],
            score: 0.95,
        };
        let got = align(&src, &face);
        let diffs: Vec<i16> = got
            .data
            .iter()
            .zip(&expected.data)
            .map(|(a, b)| (*a as i16 - *b as i16).abs())
            .filter(|d| *d > 0)
            .collect();
        // Float rounding in the transform may tip a 1/32 px step on a few pixels.
        assert!(diffs.iter().all(|d| *d <= 2), "{diffs:?}");
        assert!(diffs.len() <= 20, "{} pixels differ", diffs.len());
    }

    #[test]
    fn identity_warp_copies_and_pads_with_zero() {
        let data: Vec<u8> = (0..100 * 100).map(|i| (i % 251) as u8).collect();
        let src = Gray::new(100, 100, data);
        let out = warp_affine(&src, &[[1., 0., 0.], [0., 1., 0.]]);
        assert_eq!(out.at(5, 7), src.at(5, 7));
        assert_eq!(out.at(99, 99), src.at(99, 99));
        assert_eq!(out.at(111, 111), 0);
        // Half a pixel to the left blends neighbours evenly.
        let out = warp_affine(&src, &[[1., 0., -0.5], [0., 1., 0.]]);
        let expected = (src.at(10, 3) as u16 + src.at(11, 3) as u16).div_ceil(2);
        assert_eq!(out.at(10, 3) as u16, expected);
    }
}
