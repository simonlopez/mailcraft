//! Shared parsing of HTTP authentication challenges (RFC 9110 §11.3).
//! Both unauthenticated discovery and protocol-specific sign-in need this parser.

/// The longest `WWW-Authenticate` value read, and the most parameters kept from it: a server's
/// headers are hostile like the rest of what it sends.
const MAX_HEADER: usize = 4096;
const MAX_PARAMS: usize = 32;

/// The challenges in one `WWW-Authenticate` value: each scheme with its parameters (names lower
/// case, quoted values unquoted). `Basic realm="a", Digest realm="b", nonce="c"` is two.
pub(crate) fn challenges(value: &str) -> Vec<(String, Vec<(String, String)>)> {
    let s: Vec<char> = value.chars().take(MAX_HEADER).collect();
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let mut i = 0;
    while i < s.len() {
        while s.get(i).is_some_and(|c| *c == ',' || c.is_whitespace()) {
            i += 1;
        }
        let start = i;
        while s.get(i).is_some_and(|c| !matches!(c, ',' | '=') && !c.is_whitespace()) {
            i += 1;
        }
        let token: String = s.get(start..i).unwrap_or_default().iter().collect();
        if token.is_empty() {
            // A stray `=`: past it.
            i += 1;
            continue;
        }
        let mut j = i;
        while s.get(j).is_some_and(|c| c.is_whitespace()) {
            j += 1;
        }
        if s.get(j) != Some(&'=') {
            out.push((token.to_ascii_lowercase(), Vec::new()));
            continue;
        }
        i = j + 1;
        while s.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        let mut value = String::new();
        if s.get(i) == Some(&'"') {
            i += 1;
            while let Some(&c) = s.get(i) {
                i += 1;
                match c {
                    '"' => break,
                    '\\' => {
                        if let Some(&n) = s.get(i) {
                            value.push(n);
                            i += 1;
                        }
                    }
                    c => value.push(c),
                }
            }
        } else {
            while let Some(&c) = s.get(i).filter(|c| **c != ',') {
                value.push(c);
                i += 1;
            }
            value = value.trim().to_string();
        }
        if let Some((_, params)) = out.last_mut()
            && params.len() < MAX_PARAMS
        {
            params.push((token.to_ascii_lowercase(), value));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemes_and_quoted_parameters_are_distinct() {
        let parsed = challenges(r#"Bearer realm="Basic", bAsIc realm="mail", Digest realm="a,b", nonce="n""#);
        assert_eq!(parsed.iter().map(|(scheme, _)| scheme.as_str()).collect::<Vec<_>>(), ["bearer", "basic", "digest"]);
        assert_eq!(parsed[0].1, [("realm".to_string(), "Basic".to_string())]);
        assert_eq!(parsed[2].1, [("realm".to_string(), "a,b".to_string()), ("nonce".to_string(), "n".to_string())]);
    }

    #[test]
    fn hostile_headers_are_bounded() {
        for value in ["", "=", "Digest ,,,", "Digest realm=\"", "Digest realm=\"\\"] {
            let _ = challenges(value);
        }
        let long = format!("Digest nonce=\"n\", {}", "x=y, ".repeat(10_000));
        assert!(challenges(&long).first().is_some_and(|(_, p)| p.len() <= MAX_PARAMS));
    }
}
