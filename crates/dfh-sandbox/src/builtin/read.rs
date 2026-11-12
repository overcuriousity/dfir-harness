//! `read`: text by lines, images as images, anything else as a hexdump.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Cursor, Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::detect::{detect, image_mime};
use super::{BuiltinResult, HEXDUMP_DEFAULT, HEXDUMP_MAX, IMAGE_MAX_BYTES, READ_MAX_BYTES, READ_MAX_LINES, failed};

/// How much of the start of a file decides what kind it is.
const CLASSIFY_BYTES: u64 = 8192;
const MEGABYTE: f64 = 1024.0 * 1024.0;

pub(super) fn read(path: &Path, offset: Option<u64>, limit: Option<u64>) -> Result<BuiltinResult, String> {
    let fail = |error: std::io::Error| failed(path, "read", &error);
    // O_NONBLOCK: opening a FIFO among the evidence must not hang the call.
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path).map_err(fail)?;
    let meta = file.metadata().map_err(fail)?;
    if meta.is_dir() {
        return Err(format!("{} is a directory; list it with ls instead.", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("{} is not a regular file, so it cannot be read.", path.display()));
    }
    let mut head = Vec::new();
    (&mut file).take(CLASSIFY_BYTES).read_to_end(&mut head).map_err(fail)?;
    if let Some(mime) = image_mime(&head) {
        return image(file, head, meta.len(), mime).map_err(fail)?;
    }
    if head.contains(&0) {
        return binary(file, &head, meta.len(), offset, limit).map_err(fail)?;
    }
    text(path, BufReader::new(Cursor::new(head).chain(file)), offset, limit)
}

fn image(file: File, mut data: Vec<u8>, size: u64, mime: &str) -> std::io::Result<Result<BuiltinResult, String>> {
    if size > IMAGE_MAX_BYTES {
        return Ok(Err(format!(
            "The image is {:.1} MB; the limit is {} MB. Shrink it first.",
            size as f64 / MEGABYTE,
            IMAGE_MAX_BYTES / (1024 * 1024)
        )));
    }
    file.take(IMAGE_MAX_BYTES).read_to_end(&mut data)?;
    Ok(Ok(BuiltinResult::Image { mime: mime.into(), data: STANDARD.encode(&data), bytes: data.len() as u64 }))
}

fn binary(
    mut file: File,
    head: &[u8],
    size: u64,
    offset: Option<u64>,
    limit: Option<u64>,
) -> std::io::Result<Result<BuiltinResult, String>> {
    let start = offset.unwrap_or(0);
    if start >= size {
        return Ok(Err(format!("The offset {start} is past the end of the file, which is {size} bytes.")));
    }
    let count = limit.unwrap_or(HEXDUMP_DEFAULT).clamp(1, HEXDUMP_MAX);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(count).read_to_end(&mut bytes)?;
    Ok(Ok(BuiltinResult::Binary {
        size,
        detected: detect(head).into(),
        offset: start,
        hexdump: hexdump(&bytes, start),
    }))
}

/// The layout of `xxd`: offset, eight groups of two bytes, then the printable characters.
fn hexdump(bytes: &[u8], start: u64) -> String {
    let mut out = String::new();
    for (index, chunk) in bytes.chunks(16).enumerate() {
        let mut hex = String::new();
        for (i, byte) in chunk.iter().enumerate() {
            if i > 0 && i % 2 == 0 {
                hex.push(' ');
            }
            hex.push_str(&format!("{byte:02x}"));
        }
        let ascii: String =
            chunk.iter().map(|&byte| if (0x20..0x7f).contains(&byte) { char::from(byte) } else { '.' }).collect();
        out.push_str(&format!("{:08x}: {hex:<39}  {ascii}\n", start + (index * 16) as u64));
    }
    out
}

fn text(
    path: &Path,
    mut reader: impl BufRead,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<BuiltinResult, String> {
    let fail = |error: std::io::Error| failed(path, "read", &error);
    let first = offset.unwrap_or(1).max(1);
    let max_lines = limit.map_or(READ_MAX_LINES as u64, |limit| limit.clamp(1, READ_MAX_LINES as u64));
    let mut skipped = 0;
    while skipped < first - 1 && reader.skip_until(b'\n').map_err(fail)? > 0 {
        skipped += 1;
    }
    if first > 1 && (skipped < first - 1 || reader.fill_buf().map_err(fail)?.is_empty()) {
        return Err(format!("The offset {first} is past the end of {}, which has {skipped} lines.", path.display()));
    }
    let mut content = Vec::new();
    let mut lines = 0;
    let mut line = Vec::new();
    let mut stopped_early = false;
    while lines < max_lines {
        line.clear();
        // One byte beyond the budget tells an oversized line from one that fits exactly, without reading it whole.
        if (&mut reader).take(READ_MAX_BYTES as u64 + 1).read_until(b'\n', &mut line).map_err(fail)? == 0 {
            break;
        }
        if line.len() > READ_MAX_BYTES {
            if line.last() != Some(&b'\n') {
                reader.skip_until(b'\n').map_err(fail)?;
            }
            if lines == 0 {
                content.extend_from_slice(&line[..READ_MAX_BYTES]);
                content.extend_from_slice(format!("\n[line cut at {READ_MAX_BYTES} bytes]").as_bytes());
                lines = 1;
            } else {
                stopped_early = true;
            }
            break;
        }
        if content.len() + line.len() > READ_MAX_BYTES {
            stopped_early = true;
            break;
        }
        content.extend_from_slice(&line);
        lines += 1;
    }
    let more = stopped_early || !reader.fill_buf().map_err(fail)?.is_empty();
    Ok(BuiltinResult::Text {
        content: String::from_utf8_lossy(&content).into_owned(),
        first_line: first,
        lines,
        next_offset: more.then_some(first + lines),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fs;

    use super::*;

    fn file(bytes: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    fn numbered(count: usize) -> Vec<u8> {
        (1..=count).map(|n| format!("line {n}\n")).collect::<String>().into_bytes()
    }

    fn text_of(result: BuiltinResult) -> (String, u64, u64, Option<u64>) {
        match result {
            BuiltinResult::Text { content, first_line, lines, next_offset } => {
                (content, first_line, lines, next_offset)
            }
            other => panic!("not text: {other:?}"),
        }
    }

    #[test]
    fn a_text_file_is_returned_from_the_first_line() {
        let (_dir, path) = file(b"one\ntwo\nthree");
        let (content, first, lines, next) = text_of(read(&path, None, None).unwrap());
        assert_eq!((content.as_str(), first, lines, next), ("one\ntwo\nthree", 1, 3, None));
    }

    #[test]
    fn a_long_file_stops_at_2000_lines_and_names_the_next_offset() {
        let (_dir, path) = file(&numbered(2500));
        let (content, _, lines, next) = text_of(read(&path, None, None).unwrap());
        assert_eq!((lines, next), (2000, Some(2001)));
        assert!(content.ends_with("line 2000\n"));
    }

    #[test]
    fn a_file_of_long_lines_stops_at_50_kb_on_a_line_boundary() {
        let line = format!("{}\n", "x".repeat(1000));
        let (_dir, path) = file(line.repeat(100).as_bytes());
        let (content, _, lines, next) = text_of(read(&path, None, None).unwrap());
        assert_eq!((lines, next), (51, Some(52)));
        assert_eq!(content.len(), 51 * 1001);
        assert!(content.len() <= READ_MAX_BYTES);
    }

    #[test]
    fn a_single_line_longer_than_50_kb_is_cut_and_says_so() {
        let mut bytes = "y".repeat(READ_MAX_BYTES * 2).into_bytes();
        bytes.extend_from_slice(b"\nnext\n");
        let (_dir, path) = file(&bytes);
        let (content, _, lines, next) = text_of(read(&path, None, None).unwrap());
        assert!(content.ends_with("[line cut at 51200 bytes]"), "{}", &content[content.len() - 40..]);
        assert_eq!((lines, next), (1, Some(2)));
        let (rest, first, ..) = text_of(read(&path, Some(2), None).unwrap());
        assert_eq!((rest.as_str(), first), ("next\n", 2));
    }

    #[test]
    fn offset_and_limit_select_lines() {
        let (_dir, path) = file(&numbered(30));
        let (content, first, lines, next) = text_of(read(&path, Some(10), Some(5)).unwrap());
        assert_eq!(content, "line 10\nline 11\nline 12\nline 13\nline 14\n");
        assert_eq!((first, lines, next), (10, 5, Some(15)));
    }

    #[test]
    fn an_offset_past_the_end_is_an_error_naming_the_line_count() {
        let (_dir, path) = file(&numbered(3));
        let error = read(&path, Some(9), None).unwrap_err();
        assert!(error.contains("offset 9") && error.contains("3 lines"), "{error}");
        assert!(read(&path, Some(4), None).unwrap_err().contains("3 lines"));
    }

    #[test]
    fn invalid_utf8_inside_a_text_file_is_replaced_not_refused() {
        let (_dir, path) = file(b"caf\xe9 ok\n");
        let (content, ..) = text_of(read(&path, None, None).unwrap());
        assert_eq!(content, "caf\u{fffd} ok\n");
    }

    #[test]
    fn a_png_is_returned_as_an_image() {
        let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        bytes.extend_from_slice(b"body bytes");
        let (_dir, path) = file(&bytes);
        let BuiltinResult::Image { mime, data, bytes: size } = read(&path, None, None).unwrap() else { panic!() };
        assert_eq!((mime.as_str(), size), ("image/png", 18));
        assert_eq!(STANDARD.decode(data).unwrap(), bytes);
    }

    #[test]
    fn jpeg_gif_and_webp_are_recognised_by_their_leading_bytes() {
        for (bytes, expected) in [
            (&b"\xff\xd8\xff\xe0JFIF"[..], "image/jpeg"),
            (b"GIF89a\x01\x00", "image/gif"),
            (b"GIF87a\x01\x00", "image/gif"),
            (b"RIFF\x10\0\0\0WEBPVP8 ", "image/webp"),
        ] {
            let (_dir, path) = file(bytes);
            let BuiltinResult::Image { mime, .. } = read(&path, None, None).unwrap() else { panic!() };
            assert_eq!(mime, expected);
        }
    }

    #[test]
    fn an_image_larger_than_5_mb_is_refused_with_a_hint() {
        let mut bytes = vec![0xff, 0xd8, 0xff];
        bytes.resize(6 * 1024 * 1024, 0);
        let (_dir, path) = file(&bytes);
        assert_eq!(read(&path, None, None).unwrap_err(), "The image is 6.0 MB; the limit is 5 MB. Shrink it first.");
    }

    fn elf() -> Vec<u8> {
        let mut bytes = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        bytes.resize(16, 0);
        bytes.extend((0..1000u32).map(|n| (n % 251) as u8));
        bytes
    }

    #[test]
    fn a_binary_file_gives_size_type_and_a_hexdump_of_512_bytes() {
        let (_dir, path) = file(&elf());
        let BuiltinResult::Binary { size, detected, offset, hexdump } = read(&path, None, None).unwrap() else {
            panic!()
        };
        assert_eq!((size, detected.as_str(), offset), (1016, "ELF executable", 0));
        assert_eq!(hexdump.lines().count(), 32);
        assert_eq!(
            hexdump.lines().next().unwrap(),
            "00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............"
        );
    }

    #[test]
    fn for_a_binary_file_offset_and_limit_count_bytes() {
        let (_dir, path) = file(&elf());
        let BuiltinResult::Binary { offset, hexdump, .. } = read(&path, Some(16), Some(20)).unwrap() else { panic!() };
        assert_eq!(offset, 16);
        let lines: Vec<_> = hexdump.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("00000010: 0001 02"), "{}", lines[0]);
        assert!(lines[1].starts_with("00000020: 1011 1213"), "{}", lines[1]);
        assert_eq!(lines[1], format!("00000020: {:<39}  ....", "1011 1213"));
    }

    #[test]
    fn a_directory_is_an_error_that_suggests_ls() {
        let dir = tempfile::tempdir().unwrap();
        let error = read(dir.path(), None, None).unwrap_err();
        assert!(error.contains("is a directory") && error.contains("ls"), "{error}");
    }

    #[test]
    fn a_missing_file_is_an_error_with_the_path() {
        let error = read(Path::new("/nonexistent/evidence.bin"), None, None).unwrap_err();
        assert!(error.contains("/nonexistent/evidence.bin") && error.contains("No such file"), "{error}");
    }
}
