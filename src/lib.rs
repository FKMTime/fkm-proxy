pub mod utils;
pub use utils::client::{Consts, Options, spawn_connector};

/// Version sent in the connector hello packet and checked by the server.
///
/// It is decoupled from the crate version so releases that don't change the
/// wire format stay compatible with deployed clients. Encodes "0.3.0".
pub const PROTOCOL_VERSION: u32 = 3 << 10;

pub fn get_version_str(ver: u32) -> String {
    let s3 = ver & 0b1111111111;
    let s2 = (ver >> 10) & 0b1111111111;
    let s1 = (ver >> 20) & 0b1111111111;

    format!("{s1}.{s2}.{s3}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_version(ver: &str) -> u32 {
        ver.split('.')
            .fold(0, |acc, x| (acc << 10) + x.parse::<u32>().unwrap())
    }

    #[test]
    fn test_simple() {
        assert_eq!(parse_version("1.2.3"), (1 << 20) + (2 << 10) + 3);
    }

    #[test]
    fn test_bigger() {
        assert_eq!(parse_version("12.2.3"), (12 << 20) + (2 << 10) + 3);
    }

    #[test]
    fn test_gt() {
        assert!(parse_version("12.2.3") > parse_version("1.22.3"));
    }

    #[test]
    fn test_lt() {
        assert!(parse_version("12.2.3") < parse_version("12.22.3"));
    }

    #[test]
    fn test_convertback_simple() {
        assert_eq!(get_version_str(parse_version("1.2.3")), "1.2.3");
    }

    #[test]
    fn test_convertback_bigger() {
        assert_eq!(get_version_str(parse_version("270.410.934")), "270.410.934");
    }

    #[test]
    fn test_protocol_version_matches_0_3_0() {
        assert_eq!(PROTOCOL_VERSION, parse_version("0.3.0"));
    }
}
