use std::io;

pub fn compress(data: &[u8]) -> io::Result<Vec<u8>> {
    use snap::raw::{Encoder, max_compress_len};
    let mut encoder = Encoder::new();
    let mut compressed = vec![0u8; max_compress_len(data.len())];
    let len = encoder.compress(data, &mut compressed).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    compressed.truncate(len);
    Ok(compressed)
}

pub fn decompress(data: &[u8]) -> io::Result<Vec<u8>> {
    use snap::raw::{Decoder, decompress_len};
    let expected_len = decompress_len(data).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let mut decoder = Decoder::new();
    let mut decompressed = vec![0u8; expected_len];
    let len = decoder.decompress(data, &mut decompressed).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    decompressed.truncate(len);
    Ok(decompressed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data = b"hello world, this is some compressible text that repeats. hello world.";
        let compressed = compress(data).unwrap();
        let decompressed = decompress(&compressed).unwrap();
        assert_eq!(&decompressed[..], data);
    }

    #[test]
    fn compressed_is_smaller_for_repetitive_data() {
        let data = "aaaa".repeat(1000);
        let compressed = compress(data.as_bytes()).unwrap();
        assert!(compressed.len() < data.len());
    }

    #[test]
    fn roundtrip_empty() {
        let compressed = compress(b"").unwrap();
        let decompressed = decompress(&compressed).unwrap();
        assert!(decompressed.is_empty());
    }
}
