//! The enroll and verify loops, with the same timing, thresholds and messages
//! as the earlier Python version.
use super::{camera, clahe, normalize, sface, similarity, template, yunet, Gray, MIN_SIMILARITY};
use std::time::{Duration, Instant};

/// The two ONNX models, already checked against their pinned SHA-256.
pub struct Models {
    pub detector: Vec<u8>,
    pub recognizer: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Continue,
    Done,
    Fail(String),
}

/// Collects five consistent samples, at least 0.18 s apart, for a new profile.
#[derive(Default)]
pub struct Enrollment {
    samples: Vec<Vec<f32>>,
    last: Option<Instant>,
}

impl Enrollment {
    pub fn observe(&mut self, vector: Vec<f32>, now: Instant) -> Step {
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < Duration::from_millis(180))
        {
            return Step::Continue;
        }
        if self
            .samples
            .first()
            .is_some_and(|first| similarity(&vector, first) < MIN_SIMILARITY)
        {
            return Step::Continue;
        }
        self.samples.push(vector);
        self.last = Some(now);
        if self.samples.len() == 5 {
            Step::Done
        } else {
            Step::Continue
        }
    }

    /// The saved profile: the normalised mean of the samples.
    pub fn template(&self) -> Option<Vec<f32>> {
        template(&self.samples)
    }
}

/// Needs three matching exposures in a row; three misses in total fail.
pub struct Verification<'a> {
    reference: &'a [f32],
    matches: u32,
    misses: u32,
}

impl<'a> Verification<'a> {
    pub fn new(reference: &'a [f32]) -> Self {
        Self {
            reference,
            matches: 0,
            misses: 0,
        }
    }

    pub fn observe(&mut self, vector: &[f32]) -> Step {
        if similarity(vector, self.reference) >= MIN_SIMILARITY {
            self.matches += 1;
            if self.matches == 3 {
                return Step::Done;
            }
        } else {
            self.matches = 0;
            self.misses += 1;
            if self.misses == 3 {
                return Step::Fail("Face did not match across three usable exposures.".into());
            }
        }
        Step::Continue
    }
}

/// The single infrared camera, as the earlier Python version required.
fn only_camera() -> Result<std::path::PathBuf, String> {
    let mut found = camera::discover();
    match found.len() {
        0 => Err("No matching accessible monochrome camera found.".into()),
        1 => Ok(found.remove(0)),
        _ => Err(
            "More than one infrared camera was found, so BeauCold can't tell which one to use."
                .into(),
        ),
    }
}

/// Fingerprint one frame: detect on the original, fall back to CLAHE for dim
/// exposures, and always align and encode the original image (saved profiles
/// were made that way).
pub fn fingerprint(
    detector: &yunet::Detector,
    recognizer: &sface::Recognizer,
    frame: &Gray,
) -> Result<Option<Vec<f32>>, String> {
    let mut faces = detector.detect(frame)?;
    if faces.is_empty() {
        faces = detector.detect(&clahe::apply(frame, 2.0, 8, 8))?;
    }
    match faces.len() {
        0 => Ok(None),
        1 => Ok(normalize(
            &recognizer.embed(&sface::align(frame, &faces[0]))?,
        )),
        _ => Err("Multiple faces detected. Try again with only your face in view.".into()),
    }
}

/// Run the camera until `observe` is done or fails, or time runs out.
fn run(
    models: &Models,
    seconds: u64,
    mut observe: impl FnMut(Vec<f32>, Instant) -> Step,
) -> Result<(), String> {
    let device = only_camera()?;
    let mut cam = camera::Camera::open(&device)
        .map_err(|_| "Cannot open the camera. Close other camera applications and retry.")?;
    let detector = yunet::Detector::load(&models.detector, cam.width, cam.height)?;
    let recognizer = sface::Recognizer::load(&models.recognizer)?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut usable = 0;
    while Instant::now() < deadline {
        let frame = cam
            .frame(3000)
            .map_err(|_| "The camera did not return an image.")?;
        // The IR emitter pulses on alternating exposures; skip unlit frames.
        if !frame.is_lit() {
            continue;
        }
        let Some(vector) = fingerprint(&detector, &recognizer, &frame)? else {
            continue;
        };
        usable += 1;
        match observe(vector, Instant::now()) {
            Step::Continue => (),
            Step::Done => return Ok(()),
            Step::Fail(message) => return Err(message),
        }
    }
    Err(if usable > 0 {
        "Could not get a consistent match. Face the camera and try again."
    } else {
        "No clear face detected. Check the camera shutter and face the IR camera."
    }
    .into())
}

/// Look for 15 seconds and return a new profile.
pub fn enroll(models: &Models) -> Result<Vec<f32>, String> {
    let mut enrollment = Enrollment::default();
    run(models, 15, |v, now| enrollment.observe(v, now))?;
    enrollment
        .template()
        .ok_or_else(|| "The camera finished without saving a face profile.".into())
}

/// Look for 6 seconds and require the enrolled face.
pub fn verify(models: &Models, reference: &[f32]) -> Result<(), String> {
    let mut verification = Verification::new(reference);
    run(models, 6, |v, _| verification.observe(&v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(angle: f32) -> Vec<f32> {
        vec![angle.cos(), angle.sin()]
    }

    #[test]
    fn enrollment_spaces_samples_and_drops_strangers() {
        let mut e = Enrollment::default();
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        assert_eq!(e.observe(unit(0.), at(0)), Step::Continue);
        assert_eq!(e.observe(unit(0.1), at(100)), Step::Continue, "too soon");
        assert_eq!(
            e.observe(unit(2.0), at(300)),
            Step::Continue,
            "a different face"
        );
        for (i, ms) in [400, 600, 800].into_iter().enumerate() {
            assert_eq!(e.observe(unit(0.1 * i as f32), at(ms)), Step::Continue);
        }
        assert_eq!(e.observe(unit(0.2), at(1000)), Step::Done);
        assert_eq!(e.samples.len(), 5);
        let template = e.template().unwrap();
        assert!((similarity(&template, &unit(0.08)) - 1.).abs() < 1e-3);
    }

    #[test]
    fn verification_needs_three_in_a_row_and_fails_on_three_misses() {
        let reference = unit(0.);
        let mut v = Verification::new(&reference);
        assert_eq!(v.observe(&unit(0.1)), Step::Continue);
        assert_eq!(v.observe(&unit(0.1)), Step::Continue);
        assert_eq!(
            v.observe(&unit(2.0)),
            Step::Continue,
            "a miss resets the run"
        );
        assert_eq!(v.observe(&unit(0.1)), Step::Continue);
        assert_eq!(v.observe(&unit(0.1)), Step::Continue);
        assert_eq!(v.observe(&unit(0.1)), Step::Done);

        let mut v = Verification::new(&reference);
        for _ in 0..2 {
            assert_eq!(v.observe(&unit(2.0)), Step::Continue);
        }
        assert!(matches!(v.observe(&unit(2.0)), Step::Fail(m) if m.contains("three usable")));
    }

    #[test]
    fn the_threshold_is_inclusive() {
        // Exactly 0.50 counts as a match, as in Python (`>=`).
        let reference = unit(0.);
        let mut v = Verification::new(&reference);
        let at_threshold = unit(std::f32::consts::FRAC_PI_3 - 1e-4);
        assert!(similarity(&at_threshold, &reference) >= 0.5);
        assert_eq!(v.observe(&at_threshold), Step::Continue);
        assert_eq!(v.matches, 1);
    }
}
