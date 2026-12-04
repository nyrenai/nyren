use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Longest accepted line, including the trailing newline.
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// Serializes `msg` as one NDJSON line, trailing `\n` included.
pub fn encode_line<T: Serialize>(msg: &T) -> Vec<u8> {
    let mut line = serde_json::to_vec(msg).expect("wire types serialize infallibly");
    line.push(b'\n');
    line
}

/// Parses one NDJSON line (with or without its trailing newline) as an [`Up`](crate::Up)
/// or [`Down`](crate::Down) message.
pub fn decode_line<T: DeserializeOwned>(line: &[u8]) -> Result<T, DecodeError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(DecodeError::TooLong(line.len()));
    }
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    serde_json::from_slice(line).map_err(DecodeError::Json)
}

#[derive(Debug)]
pub enum DecodeError {
    TooLong(usize),
    Json(serde_json::Error),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::TooLong(n) => write!(f, "line of {n} bytes exceeds {MAX_LINE_BYTES}"),
            DecodeError::Json(e) => write!(f, "invalid message: {e}"),
        }
    }
}

impl std::error::Error for DecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DecodeError::TooLong(_) => None,
            DecodeError::Json(e) => Some(e),
        }
    }
}
