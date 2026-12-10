# Synthetic demo patients

`patients-with-names.csv` contains 5,000 fictional patient records generated
with [Synthea](https://github.com/synthetichealth/synthea) (Apache-2.0).
It has one row per `patient_id`, the same identifier used by the synthetic
practice event tables. `given_name` and `family_name` were joined from the
original synthetic FHIR Patient records. All other fields match the demo
patient table.

This is a steward-side test input. The running demo's patient table does not
contain the two name columns. Researcher responses are aggregates, not this
CSV. There are no real patient records or credentials in this fixture.

SHA-256 of the Git blob contents (LF line endings):
`1ae559fc7a05f2a09d6af7cfed61d6b82dc589f485fcd419d9919e585861ddf8`.
