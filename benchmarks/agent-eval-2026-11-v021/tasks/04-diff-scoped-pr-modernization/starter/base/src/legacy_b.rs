use std::path::Path;

/// Takes a queued job ID only when it meets or exceeds `min_id`.
pub fn take_ready_job(pending: &mut Option<u64>, min_id: u64) -> Option<u64> {
    if pending.as_ref().is_some_and(|id| *id >= min_id) {
        pending.take()
    } else {
        None
    }
}

/// Returns whether a configured include path is empty.
pub fn is_blank_path(path: &Path) -> bool {
    path.as_os_str().is_empty()
}

/// Counts adjacent pairs whose delta exceeds `limit`.
pub fn count_large_jumps(samples: &[i32], limit: i32) -> usize {
    let mut jumps = 0;
    for pair in samples.windows(2) {
        if (pair[1] - pair[0]).abs() > limit {
            jumps += 1;
        }
    }
    jumps
}

/// Extracts an angle-bracketed legacy reference such as `<core>`.
pub fn unwrap_angle_ref(raw: &str) -> Option<&str> {
    raw.strip_prefix('<').and_then(|s| s.strip_suffix('>'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_job_above_threshold() {
        let mut slot = Some(42);
        assert_eq!(take_ready_job(&mut slot, 50), None);
        assert_eq!(slot, Some(42));
        assert_eq!(take_ready_job(&mut slot, 42), Some(42));
        assert_eq!(slot, None);
    }

    #[test]
    fn detects_blank_path() {
        assert!(is_blank_path(Path::new("")));
        assert!(!is_blank_path(Path::new("rules.conf")));
    }

    #[test]
    fn counts_jumps() {
        assert_eq!(count_large_jumps(&[1, 2, 10, 11, 25], 5), 2);
        assert_eq!(count_large_jumps(&[5], 1), 0);
    }

    #[test]
    fn unwraps_angle_ref() {
        assert_eq!(unwrap_angle_ref("<alpha>"), Some("alpha"));
        assert_eq!(unwrap_angle_ref("alpha"), None);
    }
}
