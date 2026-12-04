//! karst-version's integration tests, in one binary.

mod constraint;
mod hostile;
mod schemes;
mod vectors;

pub type TestResult = Result<(), Box<dyn std::error::Error>>;
