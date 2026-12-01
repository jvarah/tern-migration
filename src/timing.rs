//! Per-role wall-clock accounting. `timed(role, f)` adds the time spent in `f` to `role` for the
//! current benchmark iteration. Labels may nest (e.g. "se-sign" inside "user"), in which case
//! the inner label is a breakdown of the outer one.

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

static CURRENT: LazyLock<Mutex<BTreeMap<String, f64>>> = LazyLock::new(|| Mutex::new(BTreeMap::new()));

pub fn timed<T>(role: &str, f: impl FnOnce() -> T) -> T {
    let t0 = Instant::now();
    let out = f();
    let ms = t0.elapsed().as_secs_f64() * 1e3;
    *CURRENT.lock().unwrap().entry(role.to_string()).or_default() += ms;
    out
}

/// Take (and reset) the timings accumulated since the last call.
pub fn take() -> BTreeMap<String, f64> {
    std::mem::take(&mut *CURRENT.lock().unwrap())
}
