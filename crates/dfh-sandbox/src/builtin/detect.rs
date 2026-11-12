//! What a file is, from its leading bytes.

/// The MIME type of an image by its signature.
pub(super) fn image_mime(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if head.len() >= 12 && head.starts_with(b"RIFF") && &head[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

const SIGNATURES: &[(&[u8], &str)] = &[
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE executable"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "gzip compressed data"),
    (b"BZh", "bzip2 compressed data"),
    (b"\xfd7zXZ\x00", "xz compressed data"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"ElfFile\x00", "Windows event log"),
    (b"regf", "Windows registry hive"),
    (b"EVF", "EWF evidence image"),
    (b"\xd4\xc3\xb2\xa1", "pcap capture"),
    (b"\xa1\xb2\xc3\xd4", "pcap capture"),
    (b"\x4d\x3c\xb2\xa1", "pcap capture"),
    (b"\xa1\xb2\x3c\x4d", "pcap capture"),
    (b"\x0a\x0d\x0d\x0a", "pcapng capture"),
];

/// The name of the file type that `head` starts like, else `data`.
pub(super) fn detect(head: &[u8]) -> &'static str {
    SIGNATURES.iter().find(|(magic, _)| head.starts_with(magic)).map_or("data", |(_, name)| name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn forensic_formats_are_named_by_their_leading_bytes() {
        assert_eq!(detect(b"regf\0\0\0\0"), "Windows registry hive");
        assert_eq!(detect(b"ElfFile\0\0\0"), "Windows event log");
        assert_eq!(detect(b"EVF\x09\x0d\x0a\xff\x00"), "EWF evidence image");
        assert_eq!(detect(b"\x0a\x0d\x0d\x0a\x1c"), "pcapng capture");
        assert_eq!(detect(b"\xd4\xc3\xb2\xa1\x02"), "pcap capture");
        assert_eq!(detect(b"\x00\x01\x02"), "data");
    }

    #[test]
    fn a_riff_file_is_a_webp_only_with_the_webp_tag() {
        assert_eq!(image_mime(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(image_mime(b"RIFF\0\0\0\0WAVEfmt "), None);
        assert_eq!(image_mime(b"RIFF"), None);
    }
}
