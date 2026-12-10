//! Empty: exists only so the `syn` build-dependency (with its `full` feature, which
//! worker-macros 0.8.5 needs but doesn't enable) is part of the host build. See `Cargo.toml`.

use syn as _;

fn main() {}
