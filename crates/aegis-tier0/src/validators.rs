use std::net::Ipv4Addr;

const DNI_LETTERS: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";

/// Strips spaces and hyphens into an uppercase ASCII buffer.
fn normalize_alnum(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Validates a Spanish DNI (8 digits + modulo 23 control letter).
pub fn validate_dni(raw: &str) -> bool {
    let norm = normalize_alnum(raw);
    let bytes = norm.as_bytes();
    if bytes.len() != 9 {
        return false;
    }
    if !bytes[..8].iter().all(u8::is_ascii_digit) || !bytes[8].is_ascii_alphabetic() {
        return false;
    }
    let Ok(num) = norm[..8].parse::<usize>() else {
        return false;
    };
    DNI_LETTERS[num % 23] == bytes[8]
}

/// Validates a Spanish NIE (X/Y/Z + 7 digits + modulo 23 control letter).
pub fn validate_nie(raw: &str) -> bool {
    let norm = normalize_alnum(raw);
    let bytes = norm.as_bytes();
    if bytes.len() != 9 {
        return false;
    }
    let prefix_digit = match bytes[0] {
        b'X' => '0',
        b'Y' => '1',
        b'Z' => '2',
        _ => return false,
    };
    if !bytes[1..8].iter().all(u8::is_ascii_digit) || !bytes[8].is_ascii_alphabetic() {
        return false;
    }
    let mut digits = String::with_capacity(8);
    digits.push(prefix_digit);
    digits.push_str(&norm[1..8]);
    let Ok(num) = digits.parse::<usize>() else {
        return false;
    };
    DNI_LETTERS[num % 23] == bytes[8]
}

/// Validates a Spanish corporate CIF (letter + 7 digits + entity-specific digit/letter control).
pub fn validate_cif(raw: &str) -> bool {
    const CIF_CONTROL_LETTERS: &[u8; 10] = b"JABCDEFGHI";
    let norm = normalize_alnum(raw);
    let bytes = norm.as_bytes();
    if bytes.len() != 9 {
        return false;
    }
    let first = bytes[0];
    if !b"ABCDEFGHJNPQRSUVW".contains(&first) {
        return false;
    }
    if !bytes[1..8].iter().all(u8::is_ascii_digit) {
        return false;
    }

    let mut sum_even: u32 = 0;
    let mut sum_odd: u32 = 0;
    for (idx, &b) in bytes[1..8].iter().enumerate() {
        let d = (b - b'0') as u32;
        if idx % 2 == 1 {
            // 1-indexed positions 2, 4, 6
            sum_even += d;
        } else {
            // 1-indexed positions 1, 3, 5, 7
            let doubled = d * 2;
            sum_odd += (doubled / 10) + (doubled % 10);
        }
    }
    let total = sum_even + sum_odd;
    let control_digit = ((10 - (total % 10)) % 10) as usize;
    let expected_num = b'0' + control_digit as u8;
    let expected_letter = CIF_CONTROL_LETTERS[control_digit];
    let actual = bytes[8];

    match first {
        // Must end with letter
        b'K' | b'P' | b'Q' | b'R' | b'S' | b'W' | b'N' => actual == expected_letter,
        // Must end with digit
        b'A' | b'B' | b'E' | b'H' => actual == expected_num,
        // Can end with either digit or letter
        _ => actual == expected_num || actual == expected_letter,
    }
}

/// Validates a Spanish Social Security Number (NUSS / NAF, 12 digits, modulo 97).
pub fn validate_nuss(raw: &str) -> bool {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 12 {
        return false;
    }
    let Ok(prov) = digits[0..2].parse::<u64>() else {
        return false;
    };
    // Spanish provinces 01..=53 plus 66 (foreign)
    if !((1..=53).contains(&prov) || prov == 66) {
        return false;
    }
    let Ok(sub) = digits[2..10].parse::<u64>() else {
        return false;
    };
    let Ok(check) = digits[10..12].parse::<u64>() else {
        return false;
    };
    let base = if sub < 10_000_000 {
        prov * 10_000_000 + sub
    } else {
        prov * 100_000_000 + sub
    };
    base % 97 == check
}

/// Validates an IBAN using ISO 13616 MOD-97-10.
pub fn validate_iban(raw: &str) -> bool {
    let norm = normalize_alnum(raw);
    let bytes = norm.as_bytes();
    if !(15..=34).contains(&bytes.len()) {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic()
        || !bytes[1].is_ascii_alphabetic()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }
    // Enforce exact length for common European countries to avoid false positives
    let cc = &norm[0..2];
    let expected_len = match cc {
        "ES" => Some(24),
        "FR" => Some(27),
        "DE" => Some(22),
        "IT" => Some(27),
        "PT" => Some(25),
        "GB" => Some(22),
        "NL" => Some(18),
        "BE" => Some(16),
        "IE" => Some(22),
        "AT" => Some(20),
        "CH" => Some(21),
        "PL" => Some(28),
        _ => None,
    };
    if let Some(len) = expected_len
        && bytes.len() != len
    {
        return false;
    }

    // Rearrange: move first 4 chars to end, compute mod 97 incrementally
    let mut rem: u32 = 0;
    for &b in bytes[4..].iter().chain(bytes[..4].iter()) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + (b - b'0') as u32) % 97;
        } else if b.is_ascii_uppercase() {
            let val = (b - b'A' + 10) as u32;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

/// Validates a credit/debit card number with Luhn algorithm + basic IIN/BIN prefix sanity.
pub fn validate_luhn_card(raw: &str) -> bool {
    let digits: Vec<u8> = raw
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // Major card schemes start with 3 (Amex/JCB), 4 (Visa), 5 (MC), 6 (Discover)
    if !matches!(digits[0], 3..=6) {
        return false;
    }
    // Reject trivial repeated digits like 4444444444444444
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }

    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = d as u32;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Returns true if an IPv4 address belongs to private/internal/link-local corporate space.
pub fn is_internal_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // RFC1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if ip.is_private() || ip.is_link_local() {
        return true;
    }
    // CGNAT 100.64.0.0/10
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// Computes Shannon entropy (bits per byte) for secret validation.
pub fn shannon_entropy(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_spanish_ids_accurately() {
        // DNI: 12345678 % 23 = 14 -> 'Z'
        assert!(validate_dni("12345678Z"));
        assert!(validate_dni("12345678-z"));
        assert!(!validate_dni("12345678A"));

        // NIE: X1234567 -> 01234567 % 23 = 19 -> 'L'
        assert!(validate_nie("X1234567L"));
        assert!(!validate_nie("X1234567A"));

        // CIF: B85905495 (valid Spanish SL CIF)
        assert!(validate_cif("B85905495"));
        assert!(!validate_cif("B85905490"));

        // NUSS: prov=28, sub=12345678 -> 2812345678 % 97 = 40
        assert!(validate_nuss("281234567840"));
        assert!(validate_nuss("28/12345678/40"));
        assert!(!validate_nuss("281234567841"));
    }

    #[test]
    fn validates_iban_and_luhn() {
        assert!(validate_iban("ES91 2100 0418 4502 0005 1332"));
        assert!(validate_iban("DE89370400440532013000"));
        assert!(!validate_iban("ES91 2100 0418 4502 0005 1333"));

        assert!(validate_luhn_card("4532-0151-1283-0366"));
        assert!(!validate_luhn_card("4532-0151-1283-0367"));
        assert!(!validate_luhn_card("4444444444444444"));
    }

    #[test]
    fn checks_internal_ips_and_entropy() {
        assert!(is_internal_ipv4(Ipv4Addr::new(10, 0, 1, 5)));
        assert!(is_internal_ipv4(Ipv4Addr::new(172, 20, 4, 1)));
        assert!(is_internal_ipv4(Ipv4Addr::new(192, 168, 1, 100)));
        assert!(is_internal_ipv4(Ipv4Addr::new(100, 64, 1, 2)));
        assert!(!is_internal_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_internal_ipv4(Ipv4Addr::new(198, 51, 100, 1)));

        assert!(shannon_entropy("aB9$kL2mQp7xR4vZ1nW8cF") > 4.0);
        assert!(shannon_entropy("AAAAAAAAAAAAAAAAAAAA") < 0.1);
    }
}
