use sha2::{Digest, Sha256};
use std::io::{self, Read};

pub(super) fn sha256_exact(reader: impl Read, length: u64) -> io::Result<Option<String>> {
    // One extra byte distinguishes growth from an exact stream ending at length.
    let cap = length
        .checked_add(1)
        .ok_or_else(|| io::Error::other("executable runtime hash byte count overflowed"))?;
    let mut reader = reader.take(cap);
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if reader.limit() == 0 {
            return Ok(None);
        }
        digest.update(&buffer[..count]);
    }
    Ok((reader.limit() == 1).then(|| format!("{:x}", digest.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_runtime_image_digest_is_unchanged() {
        assert_eq!(
            sha256_exact(&b"abc"[..], 3).unwrap().as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            sha256_exact(&b""[..], 0).unwrap().as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    #[test]
    fn growing_runtime_image_stops_after_one_extra_byte() {
        struct Growing {
            supplied: usize,
        }
        impl Read for Growing {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                buffer.fill(0);
                self.supplied += buffer.len();
                assert!(self.supplied <= 70_001, "exceeded the admitted read");
                Ok(buffer.len())
            }
        }
        let mut reader = Growing { supplied: 0 };
        assert_eq!(sha256_exact(&mut reader, 70_000).unwrap(), None);
        assert_eq!(reader.supplied, 70_001);
    }

    #[test]
    fn short_and_overflowing_runtime_image_reads_fail_closed() {
        assert_eq!(sha256_exact(&b"abc"[..], 4).unwrap(), None);
        assert!(sha256_exact(&b"abc"[..], u64::MAX).is_err());
    }
}
