pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        // Compare a against itself to consume the same time as equal-length case,
        // then return false. The length mismatch is public info (both sides are
        // local config values), but we avoid the timing signal.
        let mut dummy = 0u8;
        for x in a.iter() {
            dummy |= x ^ x;
        }
        std::hint::black_box(dummy);
        return false;
    }
    let mut result = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_strings() {
        assert!(constant_time_eq(b"hello", b"hello"));
    }

    #[test]
    fn different_strings() {
        assert!(!constant_time_eq(b"hello", b"world"));
    }

    #[test]
    fn different_lengths() {
        assert!(!constant_time_eq(b"hello", b"hell"));
    }

    #[test]
    fn empty_equal() {
        assert!(constant_time_eq(b"", b""));
    }
}
