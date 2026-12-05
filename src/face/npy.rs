//! Reading and writing the NumPy `.npy` face profiles that the Python version saved,
//! so existing enrollments keep working.
use std::{fs, path::Path};

const MAGIC: &[u8] = b"\x93NUMPY";

/// Read a 1-D float vector saved with `np.save` (`<f4` or `<f8`, C order).
pub fn read_vector(bytes: &[u8]) -> Result<Vec<f32>, String> {
    match read_array(bytes)? {
        (dims, data) if dims.len() == 1 => Ok(data),
        _ => Err(BAD.into()),
    }
}

const BAD: &str = "Invalid face profile. Run forget and enroll again.";

/// Read rows of `width` floats: a 1-D vector of that length is one row, a
/// 2-D `(n, width)` array is n rows. Face profiles with several looks are
/// saved as the 2-D kind; a profile with one look stays a plain vector, as
/// earlier versions saved it.
pub fn read_rows(bytes: &[u8], width: usize) -> Result<Vec<Vec<f32>>, String> {
    let (dims, data) = read_array(bytes)?;
    match dims[..] {
        [n] if n == width => Ok(vec![data]),
        [rows, w] if w == width && rows > 0 => {
            Ok(data.chunks_exact(width).map(<[f32]>::to_vec).collect())
        }
        _ => Err(BAD.into()),
    }
}

/// Write rows of equal length: one row as a plain vector (the same bytes
/// as [`encode_vector`]), several as a 2-D array.
pub fn encode_rows(rows: &[Vec<f32>]) -> Vec<u8> {
    match rows {
        [one] => encode_vector(one),
        _ => {
            let flat: Vec<f32> = rows.iter().flatten().copied().collect();
            let shape = format!("({}, {})", rows.len(), rows.first().map_or(0, Vec::len));
            encode(&flat, &shape)
        }
    }
}

/// The dimensions and data of a float array saved with `np.save`.
fn read_array(bytes: &[u8]) -> Result<(Vec<usize>, Vec<f32>), String> {
    let bad = || BAD.to_string();
    if bytes.len() < 10 || &bytes[..6] != MAGIC {
        return Err(bad());
    }
    let (header_len, start) = match bytes[6] {
        1 => (u16::from_le_bytes([bytes[8], bytes[9]]) as usize, 10),
        2 | 3 if bytes.len() >= 12 => (
            u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize,
            12,
        ),
        _ => return Err(bad()),
    };
    let header = std::str::from_utf8(bytes.get(start..start + header_len).ok_or_else(bad)?)
        .map_err(|_| bad())?;
    let field = |key: &str| -> Option<&str> {
        let rest = &header[header.find(&format!("'{key}':"))? + key.len() + 3..];
        Some(rest.trim_start())
    };
    let descr = field("descr").ok_or_else(bad)?;
    let width = if descr.starts_with("'<f4'") {
        4
    } else if descr.starts_with("'<f8'") {
        8
    } else {
        return Err(bad());
    };
    if !field("fortran_order").ok_or_else(bad)?.starts_with("False") {
        return Err(bad());
    }
    let shape = field("shape").ok_or_else(bad)?;
    let dims: Vec<usize> = shape
        .strip_prefix('(')
        .and_then(|s| s.split(')').next())
        .ok_or_else(bad)?
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().map_err(|_| bad()))
        .collect::<Result<_, _>>()?;
    if dims.is_empty() || dims.len() > 2 {
        return Err(bad());
    }
    let n: usize = dims.iter().product();
    let data = &bytes[start + header_len..];
    if data.len() != n * width {
        return Err(bad());
    }
    Ok((
        dims,
        data.chunks_exact(width)
            .map(|c| {
                if width == 4 {
                    f32::from_le_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    f64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]) as f32
                }
            })
            .collect(),
    ))
}

/// Write a float32 vector in the same layout `np.save` uses (format 1.0).
pub fn encode_vector(values: &[f32]) -> Vec<u8> {
    encode(values, &format!("({},)", values.len()))
}

fn encode(values: &[f32], shape: &str) -> Vec<u8> {
    let mut header = format!("{{'descr': '<f4', 'fortran_order': False, 'shape': {shape}, }}");
    // Pad with spaces so the data starts on a 64-byte boundary, ending in '\n'.
    while (10 + header.len() + 1) % 64 != 0 {
        header.push(' ');
    }
    header.push('\n');
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&[1, 0]);
    out.extend_from_slice(&(header.len() as u16).to_le_bytes());
    out.extend_from_slice(header.as_bytes());
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn read_profile(path: &Path) -> Result<Vec<f32>, String> {
    let bytes = fs::read(path).map_err(|_| "Run enroll once before verifying.".to_string())?;
    read_vector(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/face");
        fs::read(dir.join(name)).unwrap()
    }

    #[test]
    fn reads_numpy_float32_and_float64_vectors() {
        // Written by `np.save` from NumPy 2.0: np.arange(4) / 8 as float32 and float64.
        let expected = vec![0., 0.125, 0.25, 0.375];
        assert_eq!(read_vector(&fixture("vector-f4.npy")).unwrap(), expected);
        assert_eq!(read_vector(&fixture("vector-f8.npy")).unwrap(), expected);
    }

    #[test]
    fn writes_what_numpy_writes() {
        assert_eq!(
            encode_vector(&[0., 0.125, 0.25, 0.375]),
            fixture("vector-f4.npy")
        );
        let v: Vec<f32> = (0..128).map(|i| i as f32 / 128.).collect();
        assert_eq!(read_vector(&encode_vector(&v)).unwrap(), v);
    }

    #[test]
    fn rejects_other_layouts() {
        let good = encode_vector(&[1., 2.]);
        // Replace bytes in the text header only; the float data is not text.
        let swap = |from: &str, to: &str| {
            assert_eq!(from.len(), to.len());
            let mut bytes = good.clone();
            let at = bytes
                .windows(from.len())
                .position(|w| w == from.as_bytes())
                .unwrap();
            bytes[at..at + to.len()].copy_from_slice(to.as_bytes());
            bytes
        };
        assert!(read_vector(&swap("<f4", "<i4")).is_err());
        assert!(read_vector(&swap("False", "True ")).is_err());
        assert!(
            read_vector(&good[..good.len() - 1]).is_err(),
            "truncated data"
        );
        assert!(read_vector(b"not numpy").is_err());
    }

    #[test]
    fn rows_round_trip_and_one_row_stays_a_plain_vector() {
        let a: Vec<f32> = (0..128).map(|i| i as f32 / 128.).collect();
        let b: Vec<f32> = (0..128).map(|i| -(i as f32) / 128.).collect();
        // One look: the very bytes earlier versions saved.
        assert_eq!(encode_rows(std::slice::from_ref(&a)), encode_vector(&a));
        assert_eq!(read_rows(&encode_vector(&a), 128).unwrap(), vec![a.clone()]);
        let two = encode_rows(&[a.clone(), b.clone()]);
        assert_eq!(read_rows(&two, 128).unwrap(), vec![a.clone(), b]);
        // A 2-D profile isn't a single vector, and rows must have the width.
        assert!(read_vector(&two).is_err());
        assert!(read_rows(&two, 64).is_err());
        assert!(read_rows(&encode_vector(&[1., 2.]), 128).is_err());
    }
}
