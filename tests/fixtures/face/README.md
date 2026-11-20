# Face pipeline fixtures

Small synthetic images (never camera frames) with reference results from
OpenCV 4.10.0, used by the unit tests in `src/face/`.

- `clahe-in-*.pgm`: generated gradient and noise patterns with a saturated patch.
- `clahe-opencv-*.pgm`: `cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(input)`.
  The 37x29 case exercises OpenCV's edge padding (`BORDER_REFLECT_101`).
- `align-in-160x120.pgm`, `align-opencv-112.pgm`: a synthetic pattern and
  `cv2.FaceRecognizerSF.alignCrop` of it for fixed landmarks (see `sface.rs`).
- `vector-f4.npy`, `vector-f8.npy`: `np.save` (NumPy 2.0.2) of `np.arange(4) / 8`
  as float32 and float64, the format of saved face profiles.
