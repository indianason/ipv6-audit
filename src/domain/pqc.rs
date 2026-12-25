// src/domain/pqc.rs

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Separates verified wire observations from inapplicable legs and timeout-truncated probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriState<T> {
    Verified(T),
    #[default]
    NotApplicable,
    UndecidedTimeout,
}

impl<T: Copy> TriState<T> {
    #[must_use]
    pub const fn verified_opt(self) -> Option<T> {
        match self {
            Self::Verified(v) => Some(v),
            Self::NotApplicable | Self::UndecidedTimeout => None,
        }
    }
}

/// Maps TLS 1.3 NamedGroup codepoints to Vietnam's Decision 125/1226 & CSTI draft TCVN
/// (ML-KEM-768 and ML-KEM-1024) and Nov 2026 draft QCVN lifecycle tiers.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcvnKemStanding {
    ClassicalOnly = 0,
    BrokenOrWithdrawnLegacy = 1, // Withdrawn OQS SIKE/SIDH codepoints (0xFE30..=0xFE3B)
    ObsoleteKyberDraft = 2,      // Pre-FIPS 203 Kyber drafts (0x6399, 0x639A)
    UnstandardizedExperimental = 3, // Other non-IANA OQS experimental codepoints
    Sunset2030MlKem512 = 4,      // ML-KEM-512 variants (0x0200, 0x11E9, 0x11EA) — 2030 sunset
    TcvnCompliant2035 = 5, // 0x11EC (X25519MLKEM768), 0x11EB (SecP256r1MLKEM768), 0x0201 (MLKEM768)
    TcvnCompliant2040 = 6, // 0x11ED (SecP384r1MLKEM1024), 0x0202 (MLKEM1024)
}

impl TcvnKemStanding {
    #[must_use]
    pub const fn from_iana_codepoint(code: u16) -> Self {
        match code {
            0x11ED | 0x0202 => Self::TcvnCompliant2040,
            0x11EC | 0x11EB | 0x11EE | 0x0201 => Self::TcvnCompliant2035,
            0x0200 | 0x11E9 | 0x11EA => Self::Sunset2030MlKem512,
            0x6399 | 0x639A => Self::ObsoleteKyberDraft,
            0xFE30..=0xFE3B => Self::BrokenOrWithdrawnLegacy,
            0x2F00..=0x2FFF | 0xFE00..=0xFEFF => Self::UnstandardizedExperimental,
            _ => Self::ClassicalOnly,
        }
    }

    #[must_use]
    pub const fn is_tcvn_approved(self) -> bool {
        matches!(self, Self::TcvnCompliant2035 | Self::TcvnCompliant2040)
    }

    #[must_use]
    pub const fn iana_name(code: u16) -> &'static str {
        match code {
            0x11EC => "X25519MLKEM768",
            0x11EB => "SecP256r1MLKEM768",
            0x11ED => "SecP384r1MLKEM1024",
            0x0200 => "MLKEM512",
            0x0201 => "MLKEM768",
            0x0202 => "MLKEM1024",
            0x6399 => "X25519Kyber768Draft00",
            0x001D => "X25519",
            0x0017 => "secp256r1",
            0x0018 => "secp384r1",
            0x0019 => "secp521r1",
            _ => "other_named_group",
        }
    }
}

/// Classifies leaf X.509 certificate public keys against sub-1M physical-qubit RSA scaling -> Gidney (2025)
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertQuantumHorizon {
    RsaLegacySub2048 = 0,
    Rsa2048Sub1MQubit = 1, // ~1,399 logical / <1M noisy physical qubits (~5 days)
    Rsa3072Or4096FalseMargin = 2, // Only 1.46x-1.92x logical qubits over RSA-2048; high classical CPU cost
    ClassicalEccP256OrEd25519 = 3, // Compact classical auth until CA/B Forum issues ML-DSA / Dual certs
    TcvnMlDsaOrHashTree = 4,       // FIPS 204 / TCVN ML-DSA-65/87 or HB-PQSignv1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiatedKemLeg {
    pub codepoint: u16,
    pub standing: TcvnKemStanding,
    pub is_hybrid: bool,
}

impl NegotiatedKemLeg {
    #[must_use]
    pub const fn from_codepoint(codepoint: u16) -> Self {
        Self {
            codepoint,
            standing: TcvnKemStanding::from_iana_codepoint(codepoint),
            is_hybrid: matches!(codepoint, 0x11E9..=0x11EE),
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DualStackPqcParity {
    FullDualStackTcvn = 0,
    SingleStackTcvn = 1,
    SplitStackIpDrift = 2,
    SplitTransportDrift = 3,
    NonTcvnPqcVariant = 4,
    PqcPmtudBlackhole = 5,
    ClassicalOnly = 6,
    Undecided = 7,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserClientProjection {
    pub chromium_131_plus: &'static str,
    pub firefox_136_plus: &'static str,
    pub safari_ios_26_plus: &'static str,
    pub legacy_ios_18_fallback: &'static str,
    pub first_visit_h3_via_type65: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualStackPqcMatrix {
    pub ipv6_tcp: TriState<NegotiatedKemLeg>,
    pub ipv6_quic: TriState<NegotiatedKemLeg>,
    pub ipv4_tcp: TriState<NegotiatedKemLeg>,
    pub ipv4_quic: TriState<NegotiatedKemLeg>,
    pub insists_on_pq: TriState<bool>,
    pub tls12_downgrade_accepted: TriState<bool>,
    pub cert_horizon: TriState<CertQuantumHorizon>,
    pub cert_chain_bytes: usize,
    pub https_rr_advertises_h3: bool,
    pub pqc_pmtud_blackhole_detected: bool,
}

impl DualStackPqcMatrix {
    #[must_use]
    pub fn parity_verdict(&self) -> DualStackPqcParity {
        if self.pqc_pmtud_blackhole_detected {
            return DualStackPqcParity::PqcPmtudBlackhole;
        }
        let v6: Vec<NegotiatedKemLeg> = [self.ipv6_tcp, self.ipv6_quic]
            .into_iter()
            .filter_map(TriState::verified_opt)
            .collect();
        let v4: Vec<NegotiatedKemLeg> = [self.ipv4_tcp, self.ipv4_quic]
            .into_iter()
            .filter_map(TriState::verified_opt)
            .collect();

        if v6.is_empty() && v4.is_empty() {
            return DualStackPqcParity::Undecided;
        }

        let all: Vec<NegotiatedKemLeg> = v6.iter().chain(v4.iter()).copied().collect();
        let any_tcvn = all.iter().any(|l| l.standing.is_tcvn_approved());
        let all_tcvn = all.iter().all(|l| l.standing.is_tcvn_approved());

        if all_tcvn {
            return if !v6.is_empty() && !v4.is_empty() {
                DualStackPqcParity::FullDualStackTcvn
            } else {
                DualStackPqcParity::SingleStackTcvn
            };
        }
        if any_tcvn {
            let v6_ok = !v6.is_empty() && v6.iter().all(|l| l.standing.is_tcvn_approved());
            let v4_ok = !v4.is_empty() && v4.iter().all(|l| l.standing.is_tcvn_approved());
            if !v6.is_empty() && !v4.is_empty() && v6_ok != v4_ok {
                return DualStackPqcParity::SplitStackIpDrift;
            }
            return DualStackPqcParity::SplitTransportDrift;
        }
        if all
            .iter()
            .any(|l| l.standing != TcvnKemStanding::ClassicalOnly)
        {
            return DualStackPqcParity::NonTcvnPqcVariant;
        }
        DualStackPqcParity::ClassicalOnly
    }

    #[must_use]
    pub fn primary_group_name(&self) -> Option<&'static str> {
        [self.ipv6_quic, self.ipv6_tcp, self.ipv4_quic, self.ipv4_tcp]
            .into_iter()
            .find_map(TriState::verified_opt)
            .map(|leg| TcvnKemStanding::iana_name(leg.codepoint))
    }

    /// Flags chains > 4,800 B that risk breaching QUIC's 3x unvalidated Initial limit under ML-DSA-65.
    #[must_use]
    pub const fn mldsa_quic_amplification_risk(&self) -> bool {
        self.cert_chain_bytes > 4_800
    }

    #[must_use]
    pub fn project_vn_browsers(&self) -> BrowserClientProjection {
        let modern = self.primary_group_name().unwrap_or("unreachable");
        let legacy = if self.primary_group_name().is_some() {
            "X25519"
        } else {
            "unreachable"
        };
        BrowserClientProjection {
            chromium_131_plus: modern,
            firefox_136_plus: modern,
            safari_ios_26_plus: modern,
            legacy_ios_18_fallback: legacy,
            first_visit_h3_via_type65: self.https_rr_advertises_h3,
        }
    }
}

/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic random inside ServerHello.
pub const HRR_RANDOM_MAGIC: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HrrParseOutcome {
    SelectedGroup(u16),
    TlsAlert { level: u8, description: u8 },
    MalformedOrIncomplete,
}

/// Zero-copy, panic-free parser reading the server's chosen NamedGroup from a 1-packet HRR record.
#[must_use]
pub fn parse_hrr_selected_group(buf: &[u8]) -> HrrParseOutcome {
    if buf.len() < 5 {
        return HrrParseOutcome::MalformedOrIncomplete;
    }
    let content_type = buf[0];
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let Some(record) = buf.get(5..5usize.saturating_add(rec_len)) else {
        return HrrParseOutcome::MalformedOrIncomplete;
    };
    if content_type == 21 {
        return if record.len() >= 2 {
            HrrParseOutcome::TlsAlert {
                level: record[0],
                description: record[1],
            }
        } else {
            HrrParseOutcome::MalformedOrIncomplete
        };
    }
    if content_type != 22 || record.len() < 4 || record[0] != 2 {
        return HrrParseOutcome::MalformedOrIncomplete;
    }
    let hs_len = ((record[1] as usize) << 16) | ((record[2] as usize) << 8) | (record[3] as usize);
    let Some(sh) = record.get(4..4usize.saturating_add(hs_len)) else {
        return HrrParseOutcome::MalformedOrIncomplete;
    };
    if sh.len() < 35 || sh[2..34] != HRR_RANDOM_MAGIC {
        return HrrParseOutcome::MalformedOrIncomplete;
    }
    let sid_len = sh[34] as usize;
    let Some(after_sid) = sh.get(35usize.saturating_add(sid_len)..) else {
        return HrrParseOutcome::MalformedOrIncomplete;
    };
    if after_sid.len() < 5 {
        return HrrParseOutcome::MalformedOrIncomplete;
    }
    let exts_len = u16::from_be_bytes([after_sid[3], after_sid[4]]) as usize;
    let Some(mut exts) = after_sid.get(5..5usize.saturating_add(exts_len)) else {
        return HrrParseOutcome::MalformedOrIncomplete;
    };
    while exts.len() >= 4 {
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        let Some(ext_body) = exts.get(4..4usize.saturating_add(ext_len)) else {
            return HrrParseOutcome::MalformedOrIncomplete;
        };
        if ext_type == 0x0033 && ext_body.len() == 2 {
            return HrrParseOutcome::SelectedGroup(u16::from_be_bytes([ext_body[0], ext_body[1]]));
        }
        exts = &exts[4 + ext_len..];
    }
    HrrParseOutcome::MalformedOrIncomplete
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_b0 = input.get(1)?;
    let (hdr_len, body_len) = if len_b0 & 0x80 == 0 {
        (2usize, len_b0 as usize)
    } else {
        let n = (len_b0 & 0x7F) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | (*input.get(2 + i)? as usize);
        }
        (2 + n, len)
    };
    let end = hdr_len.checked_add(body_len)?;
    Some((tag, input.get(hdr_len..end)?, input.get(end..)?))
}

/// Zero-dependency X.509 DER SubjectPublicKeyInfo classifier (RSA bit-width vs. ECC vs. ML-DSA/SLH-DSA).
#[must_use]
pub fn classify_leaf_cert_der(cert_der: &[u8]) -> Option<CertQuantumHorizon> {
    let (0x30, cert_body, _) = read_der_tlv(cert_der)? else {
        return None;
    };
    let (0x30, mut tbs, _) = read_der_tlv(cert_body)? else {
        return None;
    };

    // Optional [0] EXPLICIT Version
    if tbs.first().copied() == Some(0xA0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 DER elements)
    for _ in 0..5 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // subjectPublicKeyInfo SEQUENCE
    let (0x30, spki, _) = read_der_tlv(tbs)? else {
        return None;
    };
    let (0x30, alg_id, spki_rest) = read_der_tlv(spki)? else {
        return None;
    };
    let (0x06, oid, _) = read_der_tlv(alg_id)? else {
        return None;
    };

    const OID_RSA_ENC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    const OID_RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
    const OID_EC_PUBKEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
    const OID_ED448: &[u8] = &[0x2B, 0x65, 0x71];
    const OID_NIST_PQ_SIG_PREFIX: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

    if oid == OID_EC_PUBKEY || oid == OID_ED25519 || oid == OID_ED448 {
        return Some(CertQuantumHorizon::ClassicalEccP256OrEd25519);
    }
    if oid.len() == 9 && oid.starts_with(OID_NIST_PQ_SIG_PREFIX) && (0x11..=0x1F).contains(&oid[8])
    {
        return Some(CertQuantumHorizon::TcvnMlDsaOrHashTree);
    }
    if oid == OID_RSA_ENC || oid == OID_RSASSA_PSS {
        let (0x03, bit_str, _) = read_der_tlv(spki_rest)? else {
            return None;
        };
        let rsa_seq_bytes = bit_str.get(1..)?; // skip unused-bits octet
        let (0x30, rsa_pub, _) = read_der_tlv(rsa_seq_bytes)? else {
            return None;
        };
        let (0x02, mut modulus, _) = read_der_tlv(rsa_pub)? else {
            return None;
        };
        while modulus.first() == Some(&0x00) {
            modulus = &modulus[1..];
        }
        let first = *modulus.first()?;
        let bits = (modulus.len() - 1) * 8 + (8 - first.leading_zeros() as usize);
        return Some(match bits {
            0..=2047 => CertQuantumHorizon::RsaLegacySub2048,
            2048..=2560 => CertQuantumHorizon::Rsa2048Sub1MQubit,
            _ => CertQuantumHorizon::Rsa3072Or4096FalseMargin,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn full_dual_stack_tcvn_never_fires_if_any_leg_is_classical_or_sunset(
            v6_code in prop::sample::select(vec![0x001Du16, 0x0200, 0x6399, 0xFE30, 0x11EC, 0x11ED]),
            v4_code in prop::sample::select(vec![0x001Du16, 0x0200, 0x6399, 0xFE30, 0x11EC, 0x11ED]),
        ) {
            let m = DualStackPqcMatrix {
                ipv6_tcp: TriState::Verified(NegotiatedKemLeg::from_codepoint(v6_code)),
                ipv4_tcp: TriState::Verified(NegotiatedKemLeg::from_codepoint(v4_code)),
                ..Default::default()
            };
            if m.parity_verdict() == DualStackPqcParity::FullDualStackTcvn {
                prop_assert!(TcvnKemStanding::from_iana_codepoint(v6_code).is_tcvn_approved());
                prop_assert!(TcvnKemStanding::from_iana_codepoint(v4_code).is_tcvn_approved());
            }
        }

        #[test]
        fn zero_copy_hrr_and_der_parsers_never_panic_on_arbitrary_bytes(
            raw in prop::collection::vec(any::<u8>(), 0..512)
        ) {
            let _ = parse_hrr_selected_group(&raw);
            let _ = classify_leaf_cert_der(&raw);
        }
    }
}
