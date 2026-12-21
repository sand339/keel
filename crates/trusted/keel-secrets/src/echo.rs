//! Finds a credential that a response repeats or a guest request carries
//! (PLAN D118). The relay injects real credentials into requests, so an
//! honest host that echoes a header it received would hand the value to the
//! guest. The adversary is the guest, not the credentialed host, which already
//! holds the value. So the forms covered are the encodings honest servers
//! emit, which keeps the set finite.

use zeroize::Zeroizing;

/// A run of this many bytes of a value is masked on its own, which catches a
/// truncated echo. Sixteen random token characters cannot occur in normal
/// text by chance.
pub(crate) const FRAGMENT: usize = 16;

/// A pattern prefix shorter than this may be delivered before the rest of it
/// arrives, so at most three bytes of an occurrence leave unmasked.
const MIN_HELD: usize = 4;

/// The patterns derived from a set of credential values.
pub(crate) struct Echoes {
    patterns: Vec<Zeroizing<Vec<u8>>>,
    /// Whether some pattern starts with this byte, so most positions are
    /// rejected with one lookup.
    starts: [bool; 256],
    raw: Vec<Zeroizing<Vec<u8>>>,
    /// Every `FRAGMENT`-byte window of every raw value, sorted for search.
    fragments: Zeroizing<Vec<[u8; FRAGMENT]>>,
}

impl Default for Echoes {
    fn default() -> Self {
        Self {
            patterns: Vec::new(),
            starts: [false; 256],
            raw: Vec::new(),
            fragments: Zeroizing::new(Vec::new()),
        }
    }
}

impl Echoes {
    /// Derives every form of each value. A value shorter than a fragment is
    /// ignored: it could match normal text.
    pub(crate) fn new<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut echoes = Self::default();
        for value in values {
            if value.len() < FRAGMENT || echoes.raw.iter().any(|raw| raw.as_slice() == value) {
                continue;
            }
            for form in forms(value) {
                if form.len() >= FRAGMENT && !echoes.patterns.iter().any(|known| **known == *form) {
                    echoes.starts[usize::from(form[0])] = true;
                    echoes.patterns.push(form);
                }
            }
            for window in value.windows(FRAGMENT) {
                let mut fragment = [0_u8; FRAGMENT];
                fragment.copy_from_slice(window);
                echoes.fragments.push(fragment);
            }
            echoes.raw.push(Zeroizing::new(value.to_vec()));
        }
        echoes.fragments.sort_unstable();
        echoes
    }

    /// How far behind new bytes a rescan must start to see an occurrence
    /// that straddles them.
    pub(crate) fn reach(&self) -> usize {
        self.patterns
            .iter()
            .map(|pattern| pattern.len())
            .max()
            .unwrap_or(0)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// Whether any form or fragment occurs in `bytes`.
    pub(crate) fn occurs_in(&self, bytes: &[u8]) -> bool {
        !self.occurrences(bytes, 0).is_empty()
    }

    /// Overwrites with `*` every form and fragment that starts in
    /// `from..before`. The length is unchanged, so framing stays true. One
    /// that starts in a held tail is left whole for the next read, so the
    /// longer form it may complete is still recognized.
    pub(crate) fn mask(&self, bytes: &mut [u8], from: usize, before: usize) {
        for (start, end) in self.occurrences(bytes, from) {
            if start < before {
                bytes[start..end].fill(b'*');
            }
        }
    }

    /// How many trailing bytes to hold back, because they may begin a form or
    /// fragment that the next read completes.
    pub(crate) fn held(&self, bytes: &[u8]) -> usize {
        (MIN_HELD..self.reach().min(bytes.len() + 1))
            .rev()
            .find(|&length| {
                let tail = &bytes[bytes.len() - length..];
                self.patterns
                    .iter()
                    .any(|pattern| pattern.len() > length && pattern.starts_with(tail))
                    || (length < FRAGMENT
                        && self
                            .raw
                            .iter()
                            .any(|raw| raw.windows(length).any(|window| window == tail)))
            })
            .unwrap_or(0)
    }

    /// Every range that is a form, or a fragment of a raw value, found before
    /// any is masked, so one occurrence cannot hide another.
    fn occurrences(&self, bytes: &[u8], from: usize) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        if self.is_empty() {
            return found;
        }
        for start in from..bytes.len() {
            let rest = &bytes[start..];
            if self.starts[usize::from(rest[0])] {
                for pattern in &self.patterns {
                    if rest.starts_with(pattern) {
                        found.push((start, start + pattern.len()));
                    }
                }
            }
            if rest.len() >= FRAGMENT
                && self
                    .fragments
                    .binary_search_by(|fragment| fragment.as_slice().cmp(&rest[..FRAGMENT]))
                    .is_ok()
            {
                found.push((start, start + FRAGMENT));
            }
        }
        found
    }
}

/// Raw, percent-encoded, JSON- and HTML-escaped, base64 at each alignment
/// (standard and URL-safe), and hex.
fn forms(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut forms = vec![Zeroizing::new(value.to_vec())];
    for upper in [true, false] {
        forms.push(Zeroizing::new(percent(value, upper)));
        forms.push(Zeroizing::new(hex(value, upper)));
    }
    // JSON encoders that escape `/`, and those that escape `<`, `>`, and `&`
    // for HTML safety; HTML entity encoders, basic and with `/`, `+`, `=`.
    forms.push(escaped(value, |byte| match byte {
        b'/' => Some(b"\\/".to_vec()),
        _ => None,
    }));
    forms.push(escaped(value, |byte| {
        matches!(byte, b'<' | b'>' | b'&').then(|| format!("\\u{byte:04x}").into_bytes())
    }));
    for extended in [false, true] {
        forms.push(escaped(value, |byte| match byte {
            b'&' => Some(b"&amp;".to_vec()),
            b'<' => Some(b"&lt;".to_vec()),
            b'>' => Some(b"&gt;".to_vec()),
            b'"' => Some(b"&quot;".to_vec()),
            b'\'' => Some(b"&#39;".to_vec()),
            b'/' if extended => Some(b"&#x2F;".to_vec()),
            b'+' if extended => Some(b"&#43;".to_vec()),
            b'=' if extended => Some(b"&#61;".to_vec()),
            _ => None,
        }));
    }
    for alignment in 0..3 {
        let standard = aligned_base64(value, alignment);
        let url_safe = standard
            .iter()
            .map(|&byte| match byte {
                b'+' => b'-',
                b'/' => b'_',
                other => other,
            })
            .collect::<Vec<_>>();
        forms.push(standard);
        forms.push(Zeroizing::new(url_safe));
    }
    forms
}

fn escaped(value: &[u8], escape: impl Fn(u8) -> Option<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(value.len() * 2));
    for &byte in value {
        match escape(byte) {
            Some(replacement) => out.extend_from_slice(&replacement),
            None => out.push(byte),
        }
    }
    out
}

fn percent(value: &[u8], upper: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() * 3);
    for &byte in value {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte);
        } else {
            out.push(b'%');
            out.extend_from_slice(&hex(&[byte], upper));
        }
    }
    out
}

fn hex(value: &[u8], upper: bool) -> Vec<u8> {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    value
        .iter()
        .flat_map(|&byte| {
            [
                digits[usize::from(byte >> 4)],
                digits[usize::from(byte & 15)],
            ]
        })
        .collect()
}

/// The base64 characters that `value` alone determines when it starts
/// `alignment` bytes into a larger encoded stream.
fn aligned_base64(value: &[u8], alignment: usize) -> Zeroizing<Vec<u8>> {
    let mut padded = Zeroizing::new(vec![0_u8; alignment]);
    padded.extend_from_slice(value);
    let encoded = Zeroizing::new(keel_audit::standard_base64(&padded).into_bytes());
    let skip = [0, 2, 3][alignment];
    let end = (padded.len() * 8) / 6;
    Zeroizing::new(encoded[skip..end].to_vec())
}
