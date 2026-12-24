//! A zstd layer's decompressed bytes. `ruzstd` decodes one frame at a time; a layer may hold
//! several, and skippable ones between or after them (the index of a zstd:chunked layer), so
//! this reads frames until the stream ends.
//!
//! Memory: a frame that asks for a window over 128 MiB is refused before any is allocated. The
//! output is bounded by the caller. A frame's own checksum is skipped, not verified: the blob's
//! SHA-256 was, when it was downloaded.

use std::error::Error;
use std::io::{self, BufRead, Read};

use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

/// Whether a stream starting with `head` is zstd: its first frame may be a skippable one.
pub(super) fn is_zstd(head: &[u8]) -> bool {
    matches!(
        head,
        [0x28, 0xb5, 0x2f, 0xfd, ..] | [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..]
    )
}

pub(super) struct ZstdDecoder<R> {
    source: R,
    /// Kept between frames, to reuse its window's memory.
    frame: FrameDecoder,
}

impl<R: BufRead> ZstdDecoder<R> {
    pub(super) fn new(source: R) -> Self {
        Self {
            source,
            frame: FrameDecoder::new(),
        }
    }

    /// Reads the next frame's header, passing over skippable frames; false at the end of the
    /// stream, which is only between frames.
    fn next_frame(&mut self) -> io::Result<bool> {
        while !self.source.fill_buf()?.is_empty() {
            match self.frame.init(&mut self.source) {
                Ok(()) => return Ok(true),
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let length = u64::from(length);
                    if io::copy(&mut (&mut self.source).take(length), &mut io::sink())? < length {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                }
                Err(e) => return Err(to_io(e)),
            }
        }
        Ok(false)
    }
}

impl<R: BufRead> Read for ZstdDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // Before the first frame, the decoder counts as finished with nothing to collect.
        while self.frame.can_collect() == 0 {
            if self.frame.is_finished() {
                if !self.next_frame()? {
                    return Ok(0);
                }
            } else {
                self.frame
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(to_io)?;
            }
        }
        self.frame.read(buf)
    }
}

/// The decoder's error with the kind that says what went wrong: that of the failed read of the
/// source, if one failed (a truncated stream is `UnexpectedEof`); `Unsupported` for a frame
/// past what is decoded here; else the stream is corrupt.
fn to_io(e: FrameDecoderError) -> io::Error {
    let kind = match &e {
        FrameDecoderError::WindowSizeTooBig { .. } | FrameDecoderError::DictNotProvided { .. } => {
            io::ErrorKind::Unsupported
        }
        _ => std::iter::successors(e.source(), |&cause| cause.source())
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .map_or(io::ErrorKind::InvalidData, io::Error::kind),
    };
    io::Error::new(kind, e)
}
