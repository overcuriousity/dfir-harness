//! `edit`: exact replacements, all matched against the original text.

use std::fs;
use std::path::Path;

use super::write::{refuse_link, replace};
use super::{BuiltinResult, failed};
use crate::protocol::TextEdit;

pub(super) fn edit(path: &Path, edits: &[TextEdit]) -> Result<BuiltinResult, String> {
    refuse_link(path, "edit")?;
    let bytes = fs::read(path).map_err(|error| failed(path, "read", &error))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("The file {} is not valid UTF-8, so it cannot be edited as text.", path.display()))?;
    // (start, end, edit number from 1, replacement)
    let mut regions: Vec<(usize, usize, usize, &str)> = Vec::with_capacity(edits.len());
    for (index, edit) in edits.iter().enumerate() {
        let number = index + 1;
        if edit.old_text.is_empty() {
            return Err(format!("Edit {number} has an empty old text; name the text to replace."));
        }
        let starts = overlapping_starts(&text, &edit.old_text);
        let Some(&start) = starts.first() else {
            return Err(format!(
                "Edit {number}: the old text does not occur in {}; nothing was written.",
                path.display()
            ));
        };
        let count = starts.len();
        if count > 1 {
            return Err(format!("Edit {number}: the old text occurs {count} times; add context to make it unique."));
        }
        regions.push((start, start + edit.old_text.len(), number, &edit.new_text));
    }
    regions.sort_by_key(|region| region.0);
    for pair in regions.windows(2) {
        if pair[1].0 < pair[0].1 {
            let (first, second) = (pair[0].2.min(pair[1].2), pair[0].2.max(pair[1].2));
            return Err(format!("Edits {first} and {second} overlap; merge them into one edit."));
        }
    }
    let mut result = String::with_capacity(text.len());
    let mut at = 0;
    for (start, end, _, new_text) in &regions {
        result.push_str(&text[at..*start]);
        result.push_str(new_text);
        at = *end;
    }
    result.push_str(&text[at..]);
    replace(path, result.as_bytes())?;
    Ok(BuiltinResult::Edited { replacements: u32::try_from(regions.len()).unwrap_or(u32::MAX) })
}

/// Every offset where `needle` starts, matches that overlap each other included: `aa` is found twice in `aaa`.
fn overlapping_starts(text: &str, needle: &str) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut from = 0;
    while let Some(found) = text[from..].find(needle) {
        let start = from + found;
        starts.push(start);
        from = start + text[start..].chars().next().map_or(1, char::len_utf8);
    }
    starts
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn edit_of(old: &str, new: &str) -> TextEdit {
        TextEdit { old_text: old.into(), new_text: new.into() }
    }

    fn file(content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.txt");
        fs::write(&path, content).unwrap();
        (dir, path)
    }

    #[test]
    fn one_edit_replaces_its_exact_text() {
        let (_dir, path) = file("alpha beta gamma");
        assert_eq!(edit(&path, &[edit_of("beta", "BETA")]).unwrap(), BuiltinResult::Edited { replacements: 1 });
        assert_eq!(fs::read_to_string(path).unwrap(), "alpha BETA gamma");
    }

    #[test]
    fn several_edits_apply_to_the_original_text() {
        let (_dir, path) = file("one two three");
        // The second edit names text that only exists after the first one: it must still be matched originally.
        let edits = [edit_of("three", "two"), edit_of("one", "three")];
        assert_eq!(edit(&path, &edits).unwrap(), BuiltinResult::Edited { replacements: 2 });
        assert_eq!(fs::read_to_string(path).unwrap(), "three two two");
    }

    #[test]
    fn an_old_text_that_does_not_occur_is_refused_and_nothing_is_written() {
        let (_dir, path) = file("alpha beta");
        let error = edit(&path, &[edit_of("alpha", "A"), edit_of("zeta", "Z")]).unwrap_err();
        assert!(error.contains("Edit 2") && error.contains("does not occur"), "{error}");
        assert_eq!(fs::read_to_string(path).unwrap(), "alpha beta");
    }

    #[test]
    fn an_old_text_that_occurs_twice_is_refused_with_the_count() {
        let (_dir, path) = file("ab ab");
        let error = edit(&path, &[edit_of("ab", "x")]).unwrap_err();
        assert!(error.ends_with("occurs 2 times; add context to make it unique."), "{error}");
        assert_eq!(fs::read_to_string(path).unwrap(), "ab ab");
    }

    #[test]
    fn overlapping_edits_are_refused() {
        let (_dir, path) = file("abcdef");
        let error = edit(&path, &[edit_of("abcd", "x"), edit_of("cdef", "y")]).unwrap_err();
        assert_eq!(error, "Edits 1 and 2 overlap; merge them into one edit.");
        assert_eq!(fs::read_to_string(path).unwrap(), "abcdef");
    }

    #[test]
    fn an_empty_old_text_is_refused() {
        let (_dir, path) = file("abc");
        let error = edit(&path, &[edit_of("", "x")]).unwrap_err();
        assert!(error.contains("empty old text"), "{error}");
    }

    #[test]
    fn a_file_that_is_not_utf8_is_refused() {
        let (_dir, path) = file("");
        fs::write(&path, [0xff, 0xfe, b'a']).unwrap();
        assert!(edit(&path, &[edit_of("a", "b")]).unwrap_err().contains("not valid UTF-8"));
    }

    #[test]
    fn a_text_that_matches_itself_overlapping_is_not_unique() {
        let (_dir, path) = file("aaa");
        let error = edit(&path, &[edit_of("aa", "b")]).unwrap_err();
        assert!(error.ends_with("occurs 2 times; add context to make it unique."), "{error}");
        assert_eq!(fs::read_to_string(path).unwrap(), "aaa");
    }

    #[test]
    fn edit_refuses_a_symbolic_link_and_names_its_target() {
        let (dir, real) = file("keep");
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = edit(&link, &[edit_of("keep", "x")]).unwrap_err();
        assert_eq!(
            error,
            format!("{} is a symbolic link to {}; edit the target instead.", link.display(), real.display())
        );
        assert_eq!(fs::read_to_string(real).unwrap(), "keep");
    }
}
