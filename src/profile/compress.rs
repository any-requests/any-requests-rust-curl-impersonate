//! TLS certificate compression (RFC 8879).
//!
//! curl-impersonate's presets advertise `brotli`, `zlib` or all three of
//! `zlib,brotli,zstd`. BoringSSL only sends the `compress_certificate` extension
//! when each advertised algorithm has a compressor registered, so the algorithms
//! are implemented here rather than merely named.

use std::io::{self, Write};

use brotli::{CompressorWriter as BrotliEncoder, Decompressor as BrotliDecoder};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use wreq::tls::compress::{CertificateCompressionAlgorithm, CertificateCompressor, Codec};
use zstd::stream::{Decoder as ZstdDecoder, Encoder as ZstdEncoder};

/// The compressor BoringSSL advertises for one preset algorithm name.
pub(crate) fn named(name: &str) -> Option<&'static dyn CertificateCompressor> {
    match name {
        "zlib" => Some(&ZlibCompressor),
        "brotli" => Some(&BrotliCompressor),
        "zstd" => Some(&ZstdCompressor),
        _ => None,
    }
}

/// Resolve a `zlib,brotli:zstd` list into the compressors to register.
///
/// [`crate::policy::cert_compression_names`] has already rejected any name
/// outside those three, so this cannot miss; the callers used to repeat that
/// check and its error branch was unreachable.
pub(crate) fn named_list(spec: &str) -> Result<Vec<&'static dyn CertificateCompressor>, String> {
    Ok(crate::policy::cert_compression_names(spec)?.iter().filter_map(|name| named(name)).collect())
}

#[derive(Debug)]
pub struct BrotliCompressor;

#[derive(Debug)]
pub struct ZlibCompressor;

#[derive(Debug)]
pub struct ZstdCompressor;

impl CertificateCompressor for BrotliCompressor {
    fn compress(&self) -> Codec {
        Codec::Pointer(|input, output| {
            let mut writer = BrotliEncoder::new(output, input.len(), 11, 32);
            writer.write_all(input)?;
            writer.flush()?;
            Ok(())
        })
    }

    fn decompress(&self) -> Codec {
        Codec::Pointer(|input, output| {
            let mut reader = BrotliDecoder::new(input, 4096);
            io::copy(&mut reader, output)?;
            Ok(())
        })
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::BROTLI
    }
}

impl CertificateCompressor for ZlibCompressor {
    fn compress(&self) -> Codec {
        Codec::Pointer(|input, output| {
            let mut encoder = ZlibEncoder::new(output, Compression::default());
            encoder.write_all(input)?;
            encoder.finish()?;
            Ok(())
        })
    }

    fn decompress(&self) -> Codec {
        Codec::Pointer(|input, output| {
            let mut reader = ZlibDecoder::new(input);
            io::copy(&mut reader, output)?;
            Ok(())
        })
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::ZLIB
    }
}

impl CertificateCompressor for ZstdCompressor {
    fn compress(&self) -> Codec {
        Codec::Pointer(|input, output| {
            let mut encoder = ZstdEncoder::new(output, 0)?;
            encoder.write_all(input)?;
            encoder.finish()?;
            Ok(())
        })
    }

    fn decompress(&self) -> Codec {
        Codec::Pointer(|input, output| {
            let mut reader = ZstdDecoder::new(input)?;
            io::copy(&mut reader, output)?;
            Ok(())
        })
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::ZSTD
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(codec: Codec, input: &[u8], output: &mut Vec<u8>) {
        // Every compressor in this crate returns a function pointer; the
        // `Dynamic` variant is only for closure-based compressors a caller
        // might write.
        let Codec::Pointer(func) = codec else {
            return codec_is_dynamic();
        };
        func(input, output).unwrap_or_else(|error| panic!("codec failed: {error}"));
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn codec_is_dynamic() {
        unreachable!("this crate's compressors are function pointers")
    }

    fn round_trip(compressor: &dyn CertificateCompressor, input: &[u8]) {
        let mut packed = Vec::new();
        call(compressor.compress(), input, &mut packed);
        let mut plain = Vec::new();
        call(compressor.decompress(), &packed, &mut plain);
        assert_eq!(plain, input);
    }

    #[test]
    fn every_named_algorithm_round_trips() {
        for name in ["zlib", "brotli", "zstd"] {
            round_trip(named(name).unwrap(), name.repeat(200).as_bytes());
        }
    }

    #[test]
    fn an_unknown_name_has_no_compressor() {
        assert!(named("lzma").is_none());
    }

    #[test]
    fn each_algorithm_reports_its_own_codepoint() {
        assert_eq!(ZlibCompressor.algorithm(), CertificateCompressionAlgorithm::ZLIB);
        assert_eq!(BrotliCompressor.algorithm(), CertificateCompressionAlgorithm::BROTLI);
        assert_eq!(ZstdCompressor.algorithm(), CertificateCompressionAlgorithm::ZSTD);
    }
}
