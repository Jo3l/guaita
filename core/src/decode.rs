// SPDX-License-Identifier: GPL-3.0-only
//! Decoding of the captured bodies according to their `Content-Encoding`.
//!
//! Work is always done on the bounded copy from the store, never on the body delivered to the
//! client. Two caps protect against decompression bombs: an absolute output maximum and a
//! maximum expansion relative to what was captured. A compressed body that arrives cut (because
//! the capture is partial) returns whatever can be read and is not marked as an error.

use std::io::Read;

use serde::Serialize;

/// Maximum expansion relative to the input bytes of each stage.
const MAX_RATIO: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct Decoded {
    /// Decoded text. Empty when the result is binary.
    pub text: String,
    /// Decoded bytes, kept only when the result is binary: that is what an image preview is made
    /// of, and the text is empty in that case. For text bodies this stays empty, because the panel
    /// reads `text` and the bytes would only be a second copy.
    pub data: Vec<u8>,
    pub bytes: usize,
    /// The result is not reasonable UTF-8 text.
    pub binary: bool,
    /// It was cut by the expansion cap or because the capture was already trimmed.
    pub truncated: bool,
    pub error: Option<String>,
}

impl Decoded {
    fn empty(error: Option<String>) -> Self {
        Self {
            text: String::new(),
            data: Vec::new(),
            bytes: 0,
            binary: false,
            truncated: false,
            error,
        }
    }
}

struct Stage {
    data: Vec<u8>,
    capped: bool,
    error: Option<String>,
}

/// List of encodings applied, in the order the server applied them.
/// `identity` is ignored; the rest is applied in reverse order.
pub fn encodings(header: Option<&str>) -> Vec<String> {
    header
        .unwrap_or("")
        .split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty() && part != "identity")
        .collect()
}

pub fn decode(
    raw: &[u8],
    content_encoding: Option<&str>,
    capture_truncated: bool,
    max_bytes: usize,
) -> Decoded {
    let encs = encodings(content_encoding);
    if raw.is_empty() {
        return Decoded::empty(None);
    }

    if encs.is_empty() {
        return classify(raw.to_vec(), capture_truncated);
    }

    let mut current = raw.to_vec();
    let mut capped = false;
    let mut error: Option<String> = None;

    for (index, enc) in encs.iter().rev().enumerate() {
        let limit = max_bytes.min(current.len().saturating_mul(MAX_RATIO).max(4 * 1024).max(1));
        let Some(stage) = decode_one(enc, &current, limit) else {
            return Decoded::empty(Some(format!("unsupported encoding: {enc}")));
        };
        capped |= stage.capped;
        // A cut at the end of the first stage is expected if the capture was already trimmed.
        let expected_cut = index == 0 && capture_truncated && !stage.data.is_empty();
        if let Some(err) = stage.error
            && !expected_cut
        {
            error = Some(format!("{enc}: {err}"));
            current = stage.data;
            break;
        }
        current = stage.data;
    }

    let mut decoded = classify(current, capture_truncated || capped);
    decoded.error = error.or(decoded.error);
    decoded
}

fn decode_one(enc: &str, data: &[u8], limit: usize) -> Option<Stage> {
    match enc {
        "gzip" | "x-gzip" => {
            let mut reader = flate2::read::GzDecoder::new(data);
            Some(read_capped(&mut reader, limit))
        }
        "deflate" => {
            // RFC 9110 says zlib, but some servers send raw deflate.
            let mut reader = flate2::read::ZlibDecoder::new(data);
            let first = read_capped(&mut reader, limit);
            if first.error.is_some() && first.data.is_empty() {
                let mut raw = flate2::read::DeflateDecoder::new(data);
                return Some(read_capped(&mut raw, limit));
            }
            Some(first)
        }
        "br" => {
            let mut reader = brotli::Decompressor::new(data, 8 * 1024);
            Some(read_capped(&mut reader, limit))
        }
        "zstd" => match ruzstd::decoding::StreamingDecoder::new(data) {
            Ok(mut reader) => Some(read_capped(&mut reader, limit)),
            Err(err) => Some(Stage {
                data: Vec::new(),
                capped: false,
                error: Some(err.to_string()),
            }),
        },
        _ => None,
    }
}

fn read_capped(reader: &mut dyn Read, limit: usize) -> Stage {
    let mut data = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let room = limit.saturating_sub(data.len());
                if room == 0 {
                    return Stage {
                        data,
                        capped: true,
                        error: None,
                    };
                }
                let take = room.min(n);
                data.extend_from_slice(&buf[..take]);
                if take < n {
                    return Stage {
                        data,
                        capped: true,
                        error: None,
                    };
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Stage {
                    data,
                    capped: false,
                    error: Some(err.to_string()),
                };
            }
        }
    }
    Stage {
        data,
        capped: false,
        error: None,
    }
}

/// Text if it is UTF-8 without control characters, binary otherwise.
fn classify(bytes: Vec<u8>, truncated: bool) -> Decoded {
    let len = bytes.len();
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Decoded {
            text: String::new(),
            data: bytes,
            bytes: len,
            binary: true,
            truncated,
            error: None,
        };
    };
    let text = text.to_owned();
    let control = text
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    if control > 0 || text.contains('\u{0}') {
        return Decoded {
            text: String::new(),
            data: bytes,
            bytes: len,
            binary: true,
            truncated,
            error: None,
        };
    }
    Decoded {
        text,
        data: Vec::new(),
        bytes: len,
        binary: false,
        truncated,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const PAYLOAD: &str = "hello guaita, compressed test body";

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn brotli(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            enc.write_all(data).unwrap();
        }
        out
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = ruzstd::encoding::FrameCompressor::new(
            ruzstd::encoding::CompressionLevel::Uncompressed,
        );
        enc.set_source(std::io::Cursor::new(data));
        enc.set_drain(&mut out);
        enc.compress();
        out
    }

    const MAX: usize = 1024 * 1024;

    #[test]
    fn without_compression_it_returns_text() {
        let out = decode(PAYLOAD.as_bytes(), None, false, MAX);
        assert_eq!(out.text, PAYLOAD);
        assert!(!out.binary && !out.truncated);
        assert!(out.error.is_none());
    }

    #[test]
    fn all_four_formats_are_decoded() {
        let cases = [
            ("gzip", gzip(PAYLOAD.as_bytes())),
            ("deflate", zlib(PAYLOAD.as_bytes())),
            ("deflate", deflate(PAYLOAD.as_bytes())),
            ("br", brotli(PAYLOAD.as_bytes())),
            ("zstd", zstd(PAYLOAD.as_bytes())),
        ];
        for (enc, body) in cases {
            let out = decode(&body, Some(enc), false, MAX);
            assert_eq!(out.text, PAYLOAD, "{enc} did not decode");
            assert!(out.error.is_none(), "{enc}: {:?}", out.error);
        }
    }

    #[test]
    fn identity_is_ignored() {
        let out = decode(PAYLOAD.as_bytes(), Some("identity"), false, MAX);
        assert_eq!(out.text, PAYLOAD);
    }

    #[test]
    fn truncated_compressed_keeps_what_was_read_and_is_not_an_error() {
        let mut body = gzip(PAYLOAD.as_bytes());
        body.truncate(body.len() / 2);
        let out = decode(&body, Some("gzip"), true, MAX);
        assert!(!out.text.is_empty());
        assert!(out.truncated);
        assert!(out.error.is_none(), "{:?}", out.error);
    }

    #[test]
    fn corrupt_body_is_reported_without_breaking() {
        let out = decode(&[0x1f, 0x8b, 0x08, 0x00, 0xff], Some("gzip"), false, MAX);
        assert!(out.text.is_empty());
        assert!(out.error.is_some());
    }

    #[test]
    fn decompression_bomb_is_cut() {
        let payload = vec![b'a'; 4 * 1024 * 1024];
        let body = gzip(&payload);
        let out = decode(&body, Some("gzip"), false, 64 * 1024);
        assert_eq!(out.bytes, 64 * 1024);
        assert!(out.truncated);
    }

    #[test]
    fn binary_is_not_shown_as_text() {
        let raw = [0u8, 159, 146, 150, 1, 2];
        let out = decode(&raw, None, false, MAX);
        assert!(out.binary);
        assert!(out.text.is_empty());
        assert_eq!(out.bytes, raw.len());
    }

    #[test]
    fn unknown_encoding_produces_no_text() {
        let out = decode(PAYLOAD.as_bytes(), Some("compress"), false, MAX);
        assert!(out.text.is_empty());
        assert!(out.error.unwrap().contains("unsupported"));
    }

    #[test]
    fn strings_decode_in_reverse_order() {
        // Server: gzip and then brotli over the result.
        let body = brotli(&gzip(PAYLOAD.as_bytes()));
        let out = decode(&body, Some("gzip, br"), false, MAX);
        assert_eq!(out.text, PAYLOAD);
    }
}
