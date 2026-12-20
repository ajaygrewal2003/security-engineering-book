# ci/

- `detections-pipeline.yml`: example workflow with two loops (offline on every PR; live detonation nightly).
- `assert_detection.py` (you write it): given a technique, runs the converted query for every rule mapped to
  that technique against the log store, polling until `--timeout` (CloudTrail delivery typically takes several
  minutes), and fails if no hit carries the detonation's correlation marker. Output a JUnit XML report so
  CI shows a coverage matrix: technique × rule × fired / not fired / latency.
