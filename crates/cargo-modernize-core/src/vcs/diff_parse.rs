//! Pure unified diff parser (`-U0`, `-U3`, Git, and Jujutsu patches) with UTF-8 BOM handling.

use crate::fs_util::strip_utf8_bom;
use crate::path_util::normalize_rel_path_unix;
use std::ops::RangeInclusive;

/// Line-level change mask for a single file in a diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChangedLines {
    /// Entire file is newly added or untracked.
    All,
    /// Sorted, merged 1-based inclusive line ranges (`start..=end`).
    Ranges(Vec<RangeInclusive<usize>>),
}

impl Default for ChangedLines {
    fn default() -> Self {
        Self::Ranges(Vec::new())
    }
}

impl ChangedLines {
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::All => false,
            Self::Ranges(ranges) => ranges.is_empty(),
        }
    }

    pub(crate) fn intersects(&self, start_line: usize, end_line: usize) -> bool {
        match self {
            Self::All => true,
            Self::Ranges(ranges) => {
                let idx = ranges.partition_point(|r| *r.end() < start_line);
                ranges.get(idx).is_some_and(|r| *r.start() <= end_line)
            }
        }
    }

    pub(crate) fn add_range(&mut self, start: usize, end: usize) {
        if start == 0 || end < start {
            return;
        }
        match self {
            Self::All => {}
            Self::Ranges(ranges) => {
                if let Some(last) = ranges.last_mut() {
                    if start > last.end().saturating_add(1) {
                        ranges.push(start..=end);
                        return;
                    }
                    if start >= *last.start() {
                        let new_end = (*last.end()).max(end);
                        *last = *last.start()..=new_end;
                        return;
                    }
                } else {
                    ranges.push(start..=end);
                    return;
                }

                let idx = ranges.partition_point(|r| r.end().saturating_add(1) < start);
                let mut merged_start = start;
                let mut merged_end = end;
                let mut merge_end_idx = idx;
                while let Some(existing) = ranges.get(merge_end_idx)
                    && *existing.start() <= merged_end.saturating_add(1)
                {
                    merged_start = merged_start.min(*existing.start());
                    merged_end = merged_end.max(*existing.end());
                    merge_end_idx += 1;
                }
                if merge_end_idx == idx {
                    ranges.insert(idx, start..=end);
                } else {
                    if let Some(slot) = ranges.get_mut(idx) {
                        *slot = merged_start..=merged_end;
                    }
                    if merge_end_idx > idx + 1 {
                        ranges.drain((idx + 1)..merge_end_idx);
                    }
                }
            }
        }
    }

    pub(crate) fn merge_from(&mut self, other: &Self) {
        match other {
            Self::All => *self = Self::All,
            Self::Ranges(rs) => {
                for r in rs {
                    self.add_range(*r.start(), *r.end());
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct ParsedFileDiff {
    pub(super) old_path: Option<String>,
    pub(super) new_path: Option<String>,
    pub(super) is_new_file: bool,
    pub(super) is_deleted_file: bool,
    pub(super) has_hunks: bool,
    pub(super) changed_lines: ChangedLines,
}

impl ParsedFileDiff {
    pub(super) fn effective_path(&self) -> Option<&str> {
        self.new_path.as_deref().or(self.old_path.as_deref())
    }
}

/// Parses a unified diff (`git diff`, `jj diff --git`, or standard unified patch) into per-file
/// changed line sets, excluding unchanged context lines and pure deletions (`+c,0`).
pub(super) fn parse_unified_diff_checked(diff_text: &str) -> Result<Vec<ParsedFileDiff>, String> {
    let body = strip_utf8_bom(diff_text);
    let mut files: Vec<ParsedFileDiff> = Vec::new();
    let mut current: Option<ParsedFileDiff> = None;

    let raw_lines: Vec<&str> = body
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let lines: &[&str] = if raw_lines.last() == Some(&"") {
        &raw_lines[..raw_lines.len() - 1]
    } else {
        &raw_lines[..]
    };

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];

        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(prev) = current.take() {
                files.push(prev);
            }
            let (old_p, new_p) = parse_diff_git_header_paths(rest);
            current = Some(ParsedFileDiff {
                old_path: old_p,
                new_path: new_p,
                ..ParsedFileDiff::default()
            });
            i += 1;
            continue;
        }

        if line.starts_with("new file mode ") {
            if let Some(ref mut cur) = current {
                cur.is_new_file = true;
            }
            i += 1;
            continue;
        }

        if line.starts_with("deleted file mode ") {
            if let Some(ref mut cur) = current {
                cur.is_deleted_file = true;
            }
            i += 1;
            continue;
        }

        if let Some(rest) = line.strip_prefix("rename from ") {
            if let Some(ref mut cur) = current {
                cur.old_path = Some(clean_diff_header_path(rest, ""));
            }
            i += 1;
            continue;
        }

        if let Some(rest) = line.strip_prefix("rename to ") {
            if let Some(ref mut cur) = current {
                cur.new_path = Some(clean_diff_header_path(rest, ""));
            }
            i += 1;
            continue;
        }

        if let Some(rest) = line.strip_prefix("--- ") {
            if current.as_ref().is_some_and(|c| c.has_hunks)
                && let Some(prev) = current.take()
            {
                files.push(prev);
            }
            let cur = current.get_or_insert_with(ParsedFileDiff::default);
            let p = strip_timestamp_tab(rest);
            if p == "/dev/null" {
                cur.is_new_file = true;
            } else {
                cur.old_path = Some(clean_diff_header_path(p, "a/"));
            }
            i += 1;
            continue;
        }

        if let Some(rest) = line.strip_prefix("+++ ") {
            let cur = current.get_or_insert_with(ParsedFileDiff::default);
            let p = strip_timestamp_tab(rest);
            if p == "/dev/null" {
                cur.is_deleted_file = true;
            } else {
                cur.new_path = Some(clean_diff_header_path(p, "b/"));
            }
            i += 1;
            continue;
        }

        if line.starts_with("@@ ") {
            let Some((_old_start, old_count, new_start, new_count)) = parse_hunk_header(line)
            else {
                return Err(format!(
                    "malformed unified diff hunk header on line {}: `{line}`",
                    i + 1
                ));
            };
            let cur = current.get_or_insert_with(ParsedFileDiff::default);
            cur.has_hunks = true;
            let mut rem_old = old_count;
            let mut rem_new = new_count;
            let mut curr_new_line = new_start;
            let mut saw_body_line = false;
            let mut pending_run: Option<(usize, usize)> = None;

            i += 1;
            while i < lines.len() && (rem_old > 0 || rem_new > 0) {
                let bline = lines[i];
                if bline.starts_with('\\') {
                    i += 1;
                    continue;
                }
                if bline.starts_with('+') {
                    if rem_new == 0 {
                        break;
                    }
                    saw_body_line = true;
                    if curr_new_line > 0 {
                        match pending_run {
                            Some((_, ref mut end)) => *end = curr_new_line,
                            None => pending_run = Some((curr_new_line, curr_new_line)),
                        }
                    }
                    curr_new_line += 1;
                    rem_new -= 1;
                    i += 1;
                } else if bline.starts_with('-') {
                    if rem_old == 0 {
                        break;
                    }
                    if let Some((rs, re)) = pending_run.take() {
                        cur.changed_lines.add_range(rs, re);
                    }
                    saw_body_line = true;
                    rem_old -= 1;
                    i += 1;
                } else if bline.starts_with(' ') || (bline.is_empty() && rem_old > 0 && rem_new > 0)
                {
                    if rem_old == 0 || rem_new == 0 {
                        break;
                    }
                    if let Some((rs, re)) = pending_run.take() {
                        cur.changed_lines.add_range(rs, re);
                    }
                    saw_body_line = true;
                    curr_new_line += 1;
                    rem_old -= 1;
                    rem_new -= 1;
                    i += 1;
                } else {
                    break;
                }
            }
            if let Some((rs, re)) = pending_run {
                cur.changed_lines.add_range(rs, re);
            }
            while i < lines.len() && lines[i].starts_with('\\') {
                i += 1;
            }

            if !saw_body_line && new_count > 0 && new_start > 0 {
                cur.changed_lines
                    .add_range(new_start, new_start.saturating_add(new_count - 1));
            }
            continue;
        }

        i += 1;
    }

    if let Some(prev) = current {
        files.push(prev);
    }

    Ok(files)
}

/// Returns `true` when `raw_patch` (after stripping any leading UTF-8 BOM) contains unified diff headers.
pub(super) fn looks_like_unified_diff(raw_patch: &str) -> bool {
    strip_utf8_bom(raw_patch).lines().any(|line| {
        line.starts_with("diff --git ")
            || line.starts_with("--- ")
            || line.starts_with("+++ ")
            || (line.starts_with("@@ ") && parse_hunk_header(line).is_some())
            || line.starts_with("Binary files ")
    })
}

/// Parses `@@ -a[,b] +c[,d] @@ ...` into `(old_start, old_count, new_start, new_count)`.
///
/// - When `,d` is omitted (`+15`), count is `1` (`15..=15`).
/// - When `,0` is specified (`+15,0`, pure deletion), count is `0` (empty range).
fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = line.strip_prefix("@@ ")?;
    let end_at = rest.find(" @@")?;
    let coords = rest[..end_at].trim();
    let (old_spec, new_spec) = coords.split_once(' ')?;
    let (old_start, old_count) = parse_hunk_range_spec(old_spec.strip_prefix('-')?)?;
    let (new_start, new_count) = parse_hunk_range_spec(new_spec.strip_prefix('+')?)?;
    Some((old_start, old_count, new_start, new_count))
}

fn parse_hunk_range_spec(spec: &str) -> Option<(usize, usize)> {
    match spec.split_once(',') {
        Some((start_s, count_s)) => Some((start_s.parse().ok()?, count_s.parse().ok()?)),
        None => Some((spec.parse().ok()?, 1)),
    }
}

fn strip_timestamp_tab(s: &str) -> &str {
    s.split('\t').next().unwrap_or(s).trim()
}

fn clean_diff_header_path(raw: &str, prefix_to_strip: &str) -> String {
    let unquoted = unquote_c_escaped_path(raw.trim());
    let stripped = if !prefix_to_strip.is_empty() {
        unquoted
            .strip_prefix(prefix_to_strip)
            .unwrap_or(&unquoted)
            .to_string()
    } else {
        unquoted
    };
    normalize_rel_path_unix(&stripped)
}

fn parse_diff_git_header_paths(rest: &str) -> (Option<String>, Option<String>) {
    let trimmed = rest.trim();
    if trimmed.starts_with('"')
        && let Some((first, rem)) = take_quoted_token(trimmed)
    {
        let rem = rem.trim();
        let second = if rem.starts_with('"') {
            take_quoted_token(rem).map(|(s, _)| s)
        } else {
            Some(rem.to_string())
        };
        return (
            Some(clean_diff_header_path(&first, "a/")),
            second.map(|s| clean_diff_header_path(&s, "b/")),
        );
    }
    if let Some(a_rest) = trimmed.strip_prefix("a/")
        && let Some((a_part, b_part)) = a_rest.split_once(" b/")
    {
        return (
            Some(normalize_rel_path_unix(a_part)),
            Some(normalize_rel_path_unix(b_part)),
        );
    }
    (None, None)
}

fn take_quoted_token(s: &str) -> Option<(String, &str)> {
    let mut chars = s.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    let mut escaped = false;
    for (idx, ch) in chars {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some((s[..=idx].to_string(), &s[idx + 1..]));
        }
    }
    None
}

fn unquote_c_escaped_path(s: &str) -> String {
    if !(s.starts_with('"') && s.ends_with('"') && s.len() >= 2) {
        return s.to_string();
    }
    let inner = &s[1..s.len() - 1];
    let bytes = inner.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                c if (b'0'..=b'7').contains(&c)
                    && i + 3 < bytes.len()
                    && bytes[i + 2..=i + 3]
                        .iter()
                        .all(|b| (b'0'..=b'7').contains(b)) =>
                {
                    let val = u16::from(bytes[i + 1] - b'0') * 64
                        + u16::from(bytes[i + 2] - b'0') * 8
                        + u16::from(bytes[i + 3] - b'0');
                    if let Ok(byte) = u8::try_from(val) {
                        out.push(byte);
                        i += 4;
                    } else {
                        out.push(bytes[i + 1]);
                        i += 2;
                    }
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hunk_headers_including_omitted_count_and_pure_deletions() {
        assert_eq!(
            parse_hunk_header("@@ -10 +15 @@ fn foo()"),
            Some((10, 1, 15, 1))
        );
        assert_eq!(
            parse_hunk_header("@@ -10,2 +15,0 @@ fn foo()"),
            Some((10, 2, 15, 0))
        );
        assert_eq!(parse_hunk_header("@@ -0,0 +1,4 @@"), Some((0, 0, 1, 4)));

        let patch = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -5,2 +5,0 @@
-let removed_1 = 1;
-let removed_2 = 2;
@@ -20 +18 @@
-let old = 1;
+let new = 2;
";
        let files = parse_unified_diff_checked(patch).expect("valid unified diff");
        assert_eq!(files.len(), 1);
        let cl = &files[0].changed_lines;
        assert!(!cl.intersects(5, 5));
        assert!(!cl.intersects(4, 6));
        assert!(cl.intersects(18, 18));
        assert!(!cl.intersects(17, 17));
        assert!(!cl.intersects(19, 19));
    }

    #[test]
    fn context_lines_in_u3_patches_are_not_marked_changed() {
        let patch = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -10,5 +10,5 @@
 let unchanged_before_1 = 1;
 let unchanged_before_2 = 2;
-let old_target = 3;
+let new_target = 4;
 let unchanged_after_1 = 5;
 let unchanged_after_2 = 6;
";
        let files = parse_unified_diff_checked(patch).expect("valid U3 diff");
        assert_eq!(files.len(), 1);
        let cl = &files[0].changed_lines;
        assert!(!cl.intersects(10, 11));
        assert!(cl.intersects(12, 12));
        assert!(!cl.intersects(13, 14));
    }

    #[test]
    fn strips_utf8_bom_on_unified_diff_and_rejects_malformed_hunks() {
        let bom_patch = "\u{FEFF}diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n";
        assert!(looks_like_unified_diff(bom_patch));
        let files = parse_unified_diff_checked(bom_patch).expect("BOM diff must parse");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].effective_path(), Some("src/lib.rs"));
        assert!(files[0].changed_lines.intersects(1, 1));

        let malformed = "diff --git a/src/lib.rs b/src/lib.rs\n@@ bad hunk @@\n+x\n";
        let err = parse_unified_diff_checked(malformed)
            .expect_err("malformed hunk header must return Err");
        assert!(err.contains("malformed unified diff hunk header"), "{err}");
    }

    #[test]
    fn unquote_c_escaped_path_handles_octal_utf8_and_non_ascii_safely() {
        assert_eq!(
            unquote_c_escaped_path(r#""src/caf\303\251.rs""#),
            "src/café.rs"
        );
        assert_eq!(unquote_c_escaped_path("\"src/\\1🦀.rs\""), "src/1🦀.rs");
        assert_eq!(unquote_c_escaped_path(r#""src/\777.rs""#), "src/777.rs");
    }

    #[test]
    fn changed_lines_coalesces_sorted_unsorted_overlapping_adjacent_and_intersects_accurately() {
        let mut cl = ChangedLines::default();
        cl.add_range(0, 5);
        cl.add_range(8, 3);
        assert!(cl.is_empty());

        cl.add_range(1, 2);
        cl.add_range(5, 6);
        cl.add_range(10, 12);
        assert_eq!(cl, ChangedLines::Ranges(vec![1..=2, 5..=6, 10..=12]));

        cl.add_range(13, 14);
        cl.add_range(11, 12);
        cl.add_range(12, 16);
        assert_eq!(cl, ChangedLines::Ranges(vec![1..=2, 5..=6, 10..=16]));

        cl.add_range(3, 4);
        assert_eq!(cl, ChangedLines::Ranges(vec![1..=6, 10..=16]));

        let mut bridged = ChangedLines::default();
        for (s, e) in [(20, 21), (2, 3), (10, 11), (6, 7), (3, 12)] {
            bridged.add_range(s, e);
        }
        assert_eq!(bridged, ChangedLines::Ranges(vec![2..=12, 20..=21]));

        let oracle = [2..=12usize, 20..=21usize];
        for start in 0..=24 {
            for end in 0..=24 {
                let expected = oracle
                    .iter()
                    .any(|r| *r.start() <= end && start <= *r.end());
                assert_eq!(
                    bridged.intersects(start, end),
                    expected,
                    "intersects({start}, {end}) diverged"
                );
            }
        }

        let mut env = ChangedLines::default();
        env.add_range(5, 7);
        env.add_range(1, 10);
        assert_eq!(env, ChangedLines::Ranges(std::iter::once(1..=10).collect()));

        let mut extreme = ChangedLines::default();
        extreme.add_range(1, 2);
        extreme.add_range(usize::MAX, usize::MAX);
        extreme.add_range(usize::MAX - 2, usize::MAX);
        assert_eq!(
            extreme,
            ChangedLines::Ranges(vec![1..=2, (usize::MAX - 2)..=usize::MAX])
        );
        assert!(extreme.intersects(usize::MAX - 1, usize::MAX));
        assert!(!extreme.intersects(3, usize::MAX - 3));

        env.merge_from(&bridged);
        assert_eq!(env, ChangedLines::Ranges(vec![1..=12, 20..=21]));
        env.merge_from(&ChangedLines::All);
        assert_eq!(env, ChangedLines::All);
    }

    #[test]
    fn parse_unified_diff_batches_contiguous_additions_and_splits_on_context() {
        let patch = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,6 +1,8 @@
 ctx1
+add2
+add3
+add4
-del
+add5
 ctx6
+add7
+add8
\\ No newline at end of file
";
        let files = parse_unified_diff_checked(patch).expect("parse patch");
        assert_eq!(files.len(), 1);
        assert_eq!(
            files[0].changed_lines,
            ChangedLines::Ranges(vec![2..=5, 7..=8])
        );
    }
}
