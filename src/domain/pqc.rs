// src/domain/pqc.rs

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::domain::dossier::BrowserProfile;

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

/// Three-state Mail MX IPv6 readiness distinguishing missing MX AAAA from non-mail domains.
/// Defined here and re-exported at `crate::domain::MxIpv6Status` so `pqc.rs` compiles cleanly
/// without circular ordering constraints against `src/domain/dossier.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MxIpv6Status {
    VerifiedIpv6,
    #[default]
    MissingIpv6,
    /// Domain publishes zero MX records (`NODATA`) or RFC 7505 Null MX (`0 .`).
    NotApplicable,
}

impl MxIpv6Status {
    #[must_use]
    pub const fn counts_as_gate_pass(self) -> bool {
        matches!(self, Self::VerifiedIpv6 | Self::NotApplicable)
    }
}

/// Mathematical family backing a negotiated TLS 1.3 / QUIC key-exchange group (crypto-agility axis).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KemMathFamily {
    ClassicalEllipticCurve = 0,
    MlKemModuleLattice = 1,
    HqcCodeBasedBackup = 2,
    LegacyDraftOrWithdrawn = 3,
}

/// Maps TLS 1.3 NamedGroup codepoints to Vietnam's Decision 125/1226, draft TCVN (Oct 2026),
/// and Final NIST IR 8547 (Oct 2026) lifecycle tiers.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcvnKemStanding {
    ClassicalOnly = 0,
    BrokenOrWithdrawnLegacy = 1, // Withdrawn OQS SIKE/SIDH codepoints (0xFE30..=0xFE3B)
    ObsoleteKyberDraft = 2,      // Pre-FIPS 203 Kyber drafts (0x6399, 0x639A)
    UnstandardizedExperimental = 3, // Other non-IANA OQS experimental codepoints
    Sunset2030MlKem512 = 4,      // ML-KEM-512 variants (0x0200, 0x11E9, 0x11EA) — Category 1
    TcvnCompliant2035 = 5, // 0x11EC (X25519MLKEM768), 0x11EB (SecP256r1MLKEM768), 0x11EE, 0x0201
    TcvnCompliant2040 = 6, // 0x11ED (SecP384r1MLKEM1024), 0x0202 (MLKEM1024)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KemAgilityDescriptor {
    pub codepoint: u16,
    pub iana_name: &'static str,
    pub standing: TcvnKemStanding,
    pub family: KemMathFamily,
    pub is_hybrid: bool,
}

/// Single table-driven crypto-agility registry so finalized 2027 TCVN & NIST HQC codepoints slot in as data.
pub const KEM_AGILITY_REGISTRY: &[KemAgilityDescriptor] = &[
    KemAgilityDescriptor {
        codepoint: 0x11EC,
        iana_name: "X25519MLKEM768",
        standing: TcvnKemStanding::TcvnCompliant2035,
        family: KemMathFamily::MlKemModuleLattice,
        is_hybrid: true,
    },
    KemAgilityDescriptor {
        codepoint: 0x11EB,
        iana_name: "SecP256r1MLKEM768",
        standing: TcvnKemStanding::TcvnCompliant2035,
        family: KemMathFamily::MlKemModuleLattice,
        is_hybrid: true,
    },
    KemAgilityDescriptor {
        codepoint: 0x11ED,
        iana_name: "SecP384r1MLKEM1024",
        standing: TcvnKemStanding::TcvnCompliant2040,
        family: KemMathFamily::MlKemModuleLattice,
        is_hybrid: true,
    },
    KemAgilityDescriptor {
        codepoint: 0x11EE,
        iana_name: "X448MLKEM768",
        standing: TcvnKemStanding::TcvnCompliant2035,
        family: KemMathFamily::MlKemModuleLattice,
        is_hybrid: true,
    },
    KemAgilityDescriptor {
        codepoint: 0x11E9,
        iana_name: "SecP256r1MLKEM512",
        standing: TcvnKemStanding::Sunset2030MlKem512,
        family: KemMathFamily::MlKemModuleLattice,
        is_hybrid: true,
    },
    KemAgilityDescriptor {
        codepoint: 0x11EA,
        iana_name: "X25519MLKEM512",
        standing: TcvnKemStanding::Sunset2030MlKem512,
        family: KemMathFamily::MlKemModuleLattice,
        is_hybrid: true,
    },
    KemAgilityDescriptor {
        codepoint: 0x0200,
        iana_name: "MLKEM512",
        standing: TcvnKemStanding::Sunset2030MlKem512,
        family: KemMathFamily::MlKemModuleLattice,
        is_hybrid: false,
    },
    KemAgilityDescriptor {
        codepoint: 0x0201,
        iana_name: "MLKEM768",
        standing: TcvnKemStanding::TcvnCompliant2035,
        family: KemMathFamily::MlKemModuleLattice,
        is_hybrid: false,
    },
    KemAgilityDescriptor {
        codepoint: 0x0202,
        iana_name: "MLKEM1024",
        standing: TcvnKemStanding::TcvnCompliant2040,
        family: KemMathFamily::MlKemModuleLattice,
        is_hybrid: false,
    },
    KemAgilityDescriptor {
        codepoint: 0x6399,
        iana_name: "X25519Kyber768Draft00",
        standing: TcvnKemStanding::ObsoleteKyberDraft,
        family: KemMathFamily::LegacyDraftOrWithdrawn,
        is_hybrid: true,
    },
    KemAgilityDescriptor {
        codepoint: 0x639A,
        iana_name: "SecP256r1Kyber768Draft00",
        standing: TcvnKemStanding::ObsoleteKyberDraft,
        family: KemMathFamily::LegacyDraftOrWithdrawn,
        is_hybrid: true,
    },
    KemAgilityDescriptor {
        codepoint: 0x001D,
        iana_name: "X25519",
        standing: TcvnKemStanding::ClassicalOnly,
        family: KemMathFamily::ClassicalEllipticCurve,
        is_hybrid: false,
    },
    KemAgilityDescriptor {
        codepoint: 0x0017,
        iana_name: "secp256r1",
        standing: TcvnKemStanding::ClassicalOnly,
        family: KemMathFamily::ClassicalEllipticCurve,
        is_hybrid: false,
    },
    KemAgilityDescriptor {
        codepoint: 0x0018,
        iana_name: "secp384r1",
        standing: TcvnKemStanding::ClassicalOnly,
        family: KemMathFamily::ClassicalEllipticCurve,
        is_hybrid: false,
    },
    KemAgilityDescriptor {
        codepoint: 0x0019,
        iana_name: "secp521r1",
        standing: TcvnKemStanding::ClassicalOnly,
        family: KemMathFamily::ClassicalEllipticCurve,
        is_hybrid: false,
    },
];

#[must_use]
pub const fn lookup_kem_descriptor(code: u16) -> Option<&'static KemAgilityDescriptor> {
    let mut i = 0;
    while i < KEM_AGILITY_REGISTRY.len() {
        if KEM_AGILITY_REGISTRY[i].codepoint == code {
            return Some(&KEM_AGILITY_REGISTRY[i]);
        }
        i += 1;
    }
    None
}

impl TcvnKemStanding {
    #[must_use]
    pub const fn from_iana_codepoint(code: u16) -> Self {
        if let Some(desc) = lookup_kem_descriptor(code) {
            return desc.standing;
        }
        match code {
            0xFE30..=0xFE3B => Self::BrokenOrWithdrawnLegacy,
            0x2F00..=0x2FFF | 0xFE00..=0xFEFF => Self::UnstandardizedExperimental,
            _ => Self::ClassicalOnly,
        }
    }

    #[must_use]
    pub const fn math_family(code: u16) -> KemMathFamily {
        if let Some(desc) = lookup_kem_descriptor(code) {
            return desc.family;
        }
        match code {
            0x2F00..=0x2FFF | 0xFE00..=0xFEFF => KemMathFamily::LegacyDraftOrWithdrawn,
            _ => KemMathFamily::ClassicalEllipticCurve,
        }
    }

    #[must_use]
    pub const fn is_tcvn_approved(self) -> bool {
        matches!(self, Self::TcvnCompliant2035 | Self::TcvnCompliant2040)
    }

    #[must_use]
    pub const fn iana_name(code: u16) -> &'static str {
        if let Some(desc) = lookup_kem_descriptor(code) {
            desc.iana_name
        } else {
            "other_named_group"
        }
    }
}

/// Preserved 5-tier coarse horizon enum so existing PostgreSQL JSONB rows & CSV columns stay valid.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertQuantumHorizon {
    RsaLegacySub2048 = 0,
    Rsa2048Sub1MQubit = 1, // ~1,388-1,391 logical qubits (Shor Cuts, Dec 2026); deprecated >2030
    Rsa3072Or4096FalseMargin = 2, // Deprecated >2030 under Final NIST IR 8547 regardless of bit length
    ClassicalEccP256OrEd25519 = 3, // Compact classical auth; deprecated >2030 under Final NIST IR 8547
    TcvnMlDsaOrHashTree = 4, // FIPS 204/205, LAMPS Atomic Composite, or TCVN ML-DSA / HB-PQSign
}

/// Shor Cuts (arXiv:2612.28634v1 §6.1 & Fig. 1a) RSA prime-generation policy inferred from public N / 2^n.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RsaPrimePolicy {
    /// Leading bits >= 9/16 (`0x9000`): covers two-top-bits (alpha = 3/4) and main FIPS 186-5 (alpha = 1/sqrt(2)) mass.
    #[default]
    Fips186OrTwoTopBits,
    /// Leading bits in [1/2, 9/16) (`< 0x9000`): dominated by unconstrained n/2-bit primes (alpha = 1/2 tail).
    UnconstrainedHalfBitPrimes,
}

/// Exact leaf SubjectPublicKeyInfo algorithm (resolving DevOps feedback #7 & Shor Cuts pre-check).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeafKeyAlgorithm {
    #[default]
    Unknown,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    EcdsaOther,
    Ed25519,
    Ed448,
    Rsa {
        bits: u16,
        shor_cuts_logical_qubits: u16,
        mod12_residue: u8,
        prime_policy: RsaPrimePolicy,
    },
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsa,
    CompositeMlDsaEcdsa,
}

impl LeafKeyAlgorithm {
    #[must_use]
    pub const fn is_pqc_or_composite(self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsa
                | Self::CompositeMlDsaEcdsa
        )
    }

    #[must_use]
    pub fn display_label(self) -> String {
        self.localized_label(false)
    }

    /// Renders pure Vietnamese or English labels so VI Typst PDFs never leak English fragments.
    #[must_use]
    pub fn localized_label(self, is_vi: bool) -> String {
        match self {
            Self::EcdsaP256 => "ECDSA P-256 (prime256v1)".to_string(),
            Self::EcdsaP384 => "ECDSA P-384 (secp384r1)".to_string(),
            Self::EcdsaP521 => "ECDSA P-521 (secp521r1)".to_string(),
            Self::EcdsaOther => "ECDSA".to_string(),
            Self::Ed25519 => "Ed25519 (RFC 8410)".to_string(),
            Self::Ed448 => "Ed448 (RFC 8410)".to_string(),
            Self::Rsa {
                bits,
                shor_cuts_logical_qubits,
                ..
            } => {
                if (2048..=2560).contains(&bits) {
                    if is_vi {
                        format!(
                            "RSA-{bits} (~{shor_cuts_logical_qubits} Qubit logic · Loại bỏ >2030)"
                        )
                    } else {
                        format!("RSA-{bits} (~{shor_cuts_logical_qubits} Logical Qubits · Sunset >2030)")
                    }
                } else if bits < 2048 {
                    if is_vi {
                        format!("RSA-{bits} (Khóa yếu <2048 bit)")
                    } else {
                        format!("RSA-{bits} (Weak <2048-bit)")
                    }
                } else if is_vi {
                    format!("RSA-{bits} (Loại bỏ >2030 theo NIST IR 8547)")
                } else {
                    format!("RSA-{bits} (Deprecated >2030 per NIST IR 8547)")
                }
            }
            Self::MlDsa44 => "ML-DSA-44 (FIPS 204 Cat-2)".to_string(),
            Self::MlDsa65 => "TCVN / FIPS 204 ML-DSA-65".to_string(),
            Self::MlDsa87 => "TCVN / FIPS 204 ML-DSA-87".to_string(),
            Self::SlhDsa => "FIPS 205 SLH-DSA / HB-PQSign".to_string(),
            Self::CompositeMlDsaEcdsa => {
                if is_vi {
                    "Tổ hợp nguyên tử IETF LAMPS (ML-DSA + ECDSA)".to_string()
                } else {
                    "IETF LAMPS Atomic Composite (ML-DSA + ECDSA)".to_string()
                }
            }
            Self::Unknown => {
                if is_vi {
                    "Khóa công khai X.509".to_string()
                } else {
                    "X.509 Public Key".to_string()
                }
            }
        }
    }
}

/// ETRI (arXiv:2607.20800v2 §2.2) X.509 hybrid carrier structure: atomic vs. separable extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HybridCertMode {
    #[default]
    ClassicalStandard,
    PurePqc,
    /// Single composite OID (`1.3.6.1.5.5.7.6.37..54`); fails closed if verifier lacks PQC support.
    AtomicComposite,
    /// ITU-T X.509 Clause 9.8 (`2.5.29.72..74`); ignored by default RFC 5280 verifiers when non-critical.
    SeparableCatalyst {
        critical: bool,
    },
    /// Partial or truncated ITU-T Clause 9.8 Catalyst extensions (e.g. missing `altSignatureValue` or invalid FIPS 204 size).
    SeparableCatalystMalformed,
    /// Entrust / IETF Chameleon Delta Certificate Descriptor (`2.16.840.1.114027.80.6.1`).
    SeparableChameleon {
        critical: bool,
    },
    /// RFC 9763 RelatedCertificate (`1.3.6.1.5.5.7.1.36`); paired CRL/OCSP lies outside default path.
    SeparableRelatedRfc9763 {
        critical: bool,
    },
}

/// Chain-wide post-quantum signature coverage against ETRI Adversary M2 (classical CA forgery).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainPqcScope {
    #[default]
    None,
    /// Leaf carries PQC/hybrid material, but issuing Intermediate CA signature is classical RSA/ECDSA.
    LeafOnlyClassicalIssuer,
    /// Leaf and Intermediate CA(s) verify with atomic composite or pure PQC signatures.
    IssuingPath,
    /// Every presented certificate in the chain uses atomic composite or pure PQC signatures.
    FullChain,
}

/// ETRI (arXiv:2607.20800v2 §4.2 & §8.1) relying-party hybrid PKI validation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelyingPartyPqcPolicy {
    P0Legacy,
    #[default]
    P1Opportunistic,
    P2HybridRequired,
    P3Continuity,
}

/// ETRI (arXiv:2607.20800v2 Table 6) 4-valued policy-parametric contract verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqcContractVerdict {
    AcceptClassical,
    AcceptHybrid,
    Reject,
    Indeterminate,
}

/// Full zero-copy X.509 leaf & chain breakdown persisted inside `pqc_matrix` JSONB.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct X509ChainAssessment {
    pub leaf_key: LeafKeyAlgorithm,
    pub sig_alg_label: String,
    pub issuer_display: Option<String>,
    pub validity_days: Option<u32>,
    #[serde(default)]
    pub days_remaining: Option<i64>,
    #[serde(default)]
    pub is_time_expired_or_not_yet_valid: bool,
    pub exceeds_cabf_2027_100d_cap: bool,
    pub san_dns_count: u16,
    pub cert_count: u8,
    pub leaf_bytes: usize,
    pub intermediate_bytes: usize,
    pub bundled_root_bytes: usize,
    pub hybrid_mode: HybridCertMode,
    pub chain_pqc_scope: ChainPqcScope,
    /// True when separable non-critical PQC extensions are present (`Classical-Accept` silent promotion).
    pub silent_promotion_risk: bool,
    /// True when `draft-reddy-lamps-x509-pq-commit` PQC hosting continuity extension is present.
    #[serde(default)]
    pub has_pqc_continuity_ext: bool,
}

impl X509ChainAssessment {
    /// Evaluates ETRI's 4-valued contract (Sections 8.1–8.3) including lifecycle validity and M2 chain scope.
    #[must_use]
    pub const fn evaluate_contract(&self, policy: RelyingPartyPqcPolicy) -> PqcContractVerdict {
        if self.is_time_expired_or_not_yet_valid {
            return PqcContractVerdict::Reject;
        }
        if matches!(self.hybrid_mode, HybridCertMode::SeparableCatalystMalformed) {
            return match policy {
                RelyingPartyPqcPolicy::P0Legacy => PqcContractVerdict::AcceptClassical,
                RelyingPartyPqcPolicy::P1Opportunistic
                | RelyingPartyPqcPolicy::P2HybridRequired
                | RelyingPartyPqcPolicy::P3Continuity => PqcContractVerdict::Reject,
            };
        }

        let atomic_or_pure_path = matches!(
            self.hybrid_mode,
            HybridCertMode::PurePqc | HybridCertMode::AtomicComposite
        ) && matches!(
            self.chain_pqc_scope,
            ChainPqcScope::IssuingPath | ChainPqcScope::FullChain
        );

        match policy {
            RelyingPartyPqcPolicy::P0Legacy => PqcContractVerdict::AcceptClassical,
            RelyingPartyPqcPolicy::P1Opportunistic => {
                if atomic_or_pure_path {
                    PqcContractVerdict::AcceptHybrid
                } else {
                    PqcContractVerdict::AcceptClassical
                }
            }
            RelyingPartyPqcPolicy::P2HybridRequired | RelyingPartyPqcPolicy::P3Continuity => {
                if atomic_or_pure_path {
                    PqcContractVerdict::AcceptHybrid
                } else if matches!(
                    self.hybrid_mode,
                    HybridCertMode::SeparableCatalyst { .. }
                        | HybridCertMode::SeparableChameleon { .. }
                        | HybridCertMode::SeparableRelatedRfc9763 { .. }
                ) || matches!(
                    self.chain_pqc_scope,
                    ChainPqcScope::LeafOnlyClassicalIssuer
                ) {
                    // Default RFC 5280 TLS verifiers do not enforce non-critical altSignatureValue,
                    // fetch paired RFC 9763 leafB CRL/OCSP status, or protect classical ICAs against M2.
                    PqcContractVerdict::Indeterminate
                } else {
                    PqcContractVerdict::Reject
                }
            }
        }
    }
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
        let (standing, is_hybrid) = match lookup_kem_descriptor(codepoint) {
            Some(desc) => (desc.standing, desc.is_hybrid),
            None => (
                TcvnKemStanding::from_iana_codepoint(codepoint),
                matches!(codepoint, 0x11E9..=0x11EE | 0x6399 | 0x639A),
            ),
        };
        Self {
            codepoint,
            standing,
            is_hybrid,
        }
    }

    #[must_use]
    pub const fn math_family(self) -> KemMathFamily {
        TcvnKemStanding::math_family(self.codepoint)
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
    /// Origin answered on TLS 1.2 while rejecting TLS 1.3 (fixes false "unreachable" on dichvucong.gov.vn).
    LegacyTls12Only = 8,
}

/// High-level transport posture distinguishing TLS 1.2-only origins from closed/filtered port 443.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsTransportPosture {
    Tls13TcvnPqc,
    Tls13NonTcvnPqc,
    Tls13ClassicalOnly,
    LegacyTls12Only,
    Port443Unreachable,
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
    #[serde(default)]
    pub rfc8879_cert_compression: TriState<bool>,
    #[serde(default)]
    pub x509_assessment: Option<X509ChainAssessment>,
    /// Persists 3-state MX status in JSONB so PostgreSQL PDF reloads match live Web results without SQL migrations.
    #[serde(default)]
    pub mx_status: Option<MxIpv6Status>,
    /// Persists active HEv3 browser profile in JSONB so PDF Row 6 renders the exact selected profile.
    #[serde(default)]
    pub audited_profile: Option<BrowserProfile>,
    /// Tracking 'evaluated_policy'.
    #[serde(default)]
    pub evaluated_policy: Option<RelyingPartyPqcPolicy>,
}

impl DualStackPqcMatrix {
    #[must_use]
    pub const fn has_any_quic(&self) -> bool {
        self.ipv6_quic.verified_opt().is_some() || self.ipv4_quic.verified_opt().is_some()
    }

    #[must_use]
    pub fn is_legacy_tls12_only(&self) -> bool {
        self.primary_group_name().is_none()
            && self.tls12_downgrade_accepted == TriState::Verified(true)
    }

    #[must_use]
    pub fn transport_posture(&self) -> TlsTransportPosture {
        let legs: [Option<NegotiatedKemLeg>; 4] = [
            self.ipv6_tcp.verified_opt(),
            self.ipv6_quic.verified_opt(),
            self.ipv4_tcp.verified_opt(),
            self.ipv4_quic.verified_opt(),
        ];
        if legs.iter().all(Option::is_none) {
            return if self.tls12_downgrade_accepted == TriState::Verified(true) {
                TlsTransportPosture::LegacyTls12Only
            } else {
                TlsTransportPosture::Port443Unreachable
            };
        }
        if legs.iter().flatten().any(|l| l.standing.is_tcvn_approved()) {
            TlsTransportPosture::Tls13TcvnPqc
        } else if legs
            .iter()
            .flatten()
            .any(|l| l.standing != TcvnKemStanding::ClassicalOnly)
        {
            TlsTransportPosture::Tls13NonTcvnPqc
        } else {
            TlsTransportPosture::Tls13ClassicalOnly
        }
    }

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
            if self.tls12_downgrade_accepted == TriState::Verified(true) {
                return DualStackPqcParity::LegacyTls12Only;
            }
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

    /// Flags chains > 4,800 B lacking verified RFC 8879 compression that risk breaching QUIC's 3x Initial limit.
    #[must_use]
    pub fn mldsa_quic_amplification_risk(&self) -> bool {
        self.cert_chain_bytes > 4_800 && self.rfc8879_cert_compression != TriState::Verified(true)
    }

    #[must_use]
    pub fn project_vn_browsers(&self) -> BrowserClientProjection {
        if let Some(group) = self.primary_group_name() {
            BrowserClientProjection {
                chromium_131_plus: group,
                firefox_136_plus: group,
                safari_ios_26_plus: group,
                legacy_ios_18_fallback: "X25519",
                first_visit_h3_via_type65: self.has_any_quic() && self.https_rr_advertises_h3,
            }
        } else if self.is_legacy_tls12_only() {
            BrowserClientProjection {
                chromium_131_plus: "TLS 1.2 (No TLS 1.3)",
                firefox_136_plus: "TLS 1.2 (No TLS 1.3)",
                safari_ios_26_plus: "TLS 1.2 (No TLS 1.3)",
                legacy_ios_18_fallback: "TLS 1.2 (No TLS 1.3)",
                first_visit_h3_via_type65: false,
            }
        } else {
            BrowserClientProjection {
                chromium_131_plus: "unreachable",
                firefox_136_plus: "unreachable",
                safari_ios_26_plus: "unreachable",
                legacy_ios_18_fallback: "unreachable",
                first_visit_h3_via_type65: false,
            }
        }
    }

    /// Evaluates combined transport KEM + X.509 PKI authentication under ETRI's P0..P3 policy contract.
    #[must_use]
    pub fn evaluate_pqc_policy(&self, policy: RelyingPartyPqcPolicy) -> PqcContractVerdict {
        if self.transport_posture() == TlsTransportPosture::Port443Unreachable {
            return PqcContractVerdict::Reject;
        }
        let transport_pq_ok = matches!(
            self.parity_verdict(),
            DualStackPqcParity::FullDualStackTcvn | DualStackPqcParity::SingleStackTcvn
        );
        let pki_verdict = self
            .x509_assessment
            .as_ref()
            .map_or(PqcContractVerdict::AcceptClassical, |x| {
                x.evaluate_contract(policy)
            });

        if pki_verdict == PqcContractVerdict::Reject
            && !matches!(policy, RelyingPartyPqcPolicy::P0Legacy)
        {
            // Under P1, a valid classical cert with ClassicalStandard mode returns AcceptClassical from
            // `evaluate_contract`, whereas expired certs or malformed Catalyst extensions return Reject.
            if self.x509_assessment.as_ref().is_some_and(|x| {
                x.is_time_expired_or_not_yet_valid
                    || matches!(x.hybrid_mode, HybridCertMode::SeparableCatalystMalformed)
            }) {
                return PqcContractVerdict::Reject;
            }
        }

        match policy {
            RelyingPartyPqcPolicy::P0Legacy => PqcContractVerdict::AcceptClassical,
            RelyingPartyPqcPolicy::P1Opportunistic => {
                if transport_pq_ok && pki_verdict == PqcContractVerdict::AcceptHybrid {
                    PqcContractVerdict::AcceptHybrid
                } else {
                    PqcContractVerdict::AcceptClassical
                }
            }
            RelyingPartyPqcPolicy::P2HybridRequired => {
                if !transport_pq_ok {
                    PqcContractVerdict::Reject
                } else {
                    pki_verdict
                }
            }
            /*/
            RelyingPartyPqcPolicy::P3Continuity => {
                if !transport_pq_ok {
                    PqcContractVerdict::Reject
                } else if pki_verdict == PqcContractVerdict::AcceptHybrid {
                    PqcContractVerdict::AcceptHybrid
                } else {
                    pki_verdict
                }
            }
            */
            RelyingPartyPqcPolicy::P3Continuity => {
                if !transport_pq_ok {
                    PqcContractVerdict::Reject
                } else if pki_verdict == PqcContractVerdict::AcceptHybrid {
                    let has_continuity = self
                        .x509_assessment
                        .as_ref()
                        .is_some_and(|x| x.has_pqc_continuity_ext);
                    if has_continuity {
                        PqcContractVerdict::AcceptHybrid
                    } else {
                        PqcContractVerdict::Indeterminate
                    }
                } else {
                    pki_verdict
                }
            }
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

const OID_RSA_ENC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_RSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_RSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_RSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
const OID_EC_PUBKEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_CURVE_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_CURVE_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_CURVE_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_ECDSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
const OID_ED448: &[u8] = &[0x2B, 0x65, 0x71];
const OID_NIST_PQ_SIG_PREFIX: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
const OID_LAMPS_COMPOSITE_PREFIX: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06];
const OID_ATTR_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_ATTR_ORG: &[u8] = &[0x55, 0x04, 0x0A];
const OID_EXT_SAN: &[u8] = &[0x55, 0x1D, 0x11];
const OID_EXT_CATALYST_ALT_SPKI: &[u8] = &[0x55, 0x1D, 0x48]; // 2.5.29.72
const OID_EXT_CATALYST_ALT_SIG_ALG: &[u8] = &[0x55, 0x1D, 0x49]; // 2.5.29.73
const OID_EXT_CATALYST_ALT_SIG_VAL: &[u8] = &[0x55, 0x1D, 0x4A]; // 2.5.29.74
const OID_EXT_CHAMELEON_DCD: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x86, 0xFA, 0x6B, 0x50, 0x06, 0x01]; // 2.16.840.1.114027.80.6.1
const OID_EXT_RFC9763_RELATED: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x24]; // 1.3.6.1.5.5.7.1.36
const OID_EXT_PQC_CONTINUITY_PREFIX: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01];

const fn is_lamps_composite_oid(oid: &[u8]) -> bool {
    oid.len() == 8
        && oid[0] == OID_LAMPS_COMPOSITE_PREFIX[0]
        && oid[1] == OID_LAMPS_COMPOSITE_PREFIX[1]
        && oid[2] == OID_LAMPS_COMPOSITE_PREFIX[2]
        && oid[3] == OID_LAMPS_COMPOSITE_PREFIX[3]
        && oid[4] == OID_LAMPS_COMPOSITE_PREFIX[4]
        && oid[5] == OID_LAMPS_COMPOSITE_PREFIX[5]
        && oid[6] == OID_LAMPS_COMPOSITE_PREFIX[6]
        && oid[7] >= 0x25
        && oid[7] <= 0x36
}

fn is_atomic_or_pure_pqc_sig_oid(oid: &[u8]) -> bool {
    (oid.len() == 9 && oid.starts_with(OID_NIST_PQ_SIG_PREFIX) && (0x11..=0x1F).contains(&oid[8]))
        || is_lamps_composite_oid(oid)
}

fn format_sig_oid_label(oid: &[u8]) -> &'static str {
    if oid == OID_ECDSA_SHA256 {
        "ecdsa-with-SHA256"
    } else if oid == OID_ECDSA_SHA384 {
        "ecdsa-with-SHA384"
    } else if oid == OID_ECDSA_SHA512 {
        "ecdsa-with-SHA512"
    } else if oid == OID_ED25519 {
        "Ed25519"
    } else if oid == OID_ED448 {
        "Ed448"
    } else if oid == OID_RSA_SHA256 {
        "sha256WithRSAEncryption"
    } else if oid == OID_RSA_SHA384 {
        "sha384WithRSAEncryption"
    } else if oid == OID_RSA_SHA512 {
        "sha512WithRSAEncryption"
    } else if oid == OID_RSASSA_PSS {
        "RSASSA-PSS"
    } else if is_lamps_composite_oid(oid) {
        "LAMPS-Composite-ML-DSA"
    } else if oid.len() == 9 && oid.starts_with(OID_NIST_PQ_SIG_PREFIX) {
        match oid[8] {
            0x11 => "ML-DSA-44",
            0x12 => "ML-DSA-65",
            0x13 => "ML-DSA-87",
            0x14..=0x1F => "SLH-DSA",
            _ => "NIST-PQC-Sig",
        }
    } else {
        "X.509-Signature"
    }
}

const fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_two_digits(slice: &[u8]) -> Option<u32> {
    if slice.len() < 2 || !slice[0].is_ascii_digit() || !slice[1].is_ascii_digit() {
        return None;
    }
    Some(((slice[0] - b'0') as u32) * 10 + ((slice[1] - b'0') as u32))
}

fn parse_asn1_time_unix(tag: u8, bytes: &[u8]) -> Option<i64> {
    let (year, rest) = match tag {
        0x17 if bytes.len() >= 11 => {
            let yy = parse_two_digits(&bytes[0..2])? as i32;
            let full_year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (full_year, &bytes[2..])
        }
        0x18 if bytes.len() >= 13 => {
            let y_hi = parse_two_digits(&bytes[0..2])? as i32;
            let y_lo = parse_two_digits(&bytes[2..4])? as i32;
            (y_hi * 100 + y_lo, &bytes[4..])
        }
        _ => return None,
    };
    let month = parse_two_digits(rest.get(0..2)?)?;
    let day = parse_two_digits(rest.get(2..4)?)?;
    let hour = parse_two_digits(rest.get(4..6)?)?;
    let min = parse_two_digits(rest.get(6..8)?)?;
    let sec = if rest.len() >= 10 && rest[8].is_ascii_digit() && rest[9].is_ascii_digit() {
        parse_two_digits(&rest[8..10])?
    } else {
        0
    };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + (hour as i64) * 3_600 + (min as i64) * 60 + (sec as i64))
}

fn parse_validity_window(validity_body: &[u8]) -> Option<(i64, i64, u32)> {
    let (t1_tag, t1_val, rest) = read_der_tlv(validity_body)?;
    let (t2_tag, t2_val, _) = read_der_tlv(rest)?;
    let start = parse_asn1_time_unix(t1_tag, t1_val)?;
    let end = parse_asn1_time_unix(t2_tag, t2_val)?;
    let span_secs = end.saturating_sub(start).max(0);
    let span_days = ((span_secs + 43_200) / 86_400) as u32;
    Some((start, end, span_days))
}

fn extract_x500_org_or_cn(mut name_seq: &[u8]) -> Option<String> {
    let mut org: Option<String> = None;
    let mut cn: Option<String> = None;
    while !name_seq.is_empty() {
        let (0x31, mut rdn_set, next_rdn) = read_der_tlv(name_seq)? else {
            break;
        };
        name_seq = next_rdn;
        while !rdn_set.is_empty() {
            let (0x30, attr_tv, next_attr) = read_der_tlv(rdn_set)? else {
                break;
            };
            rdn_set = next_attr;
            let Some((0x06, oid, val_tlv)) = read_der_tlv(attr_tv) else {
                continue;
            };
            let Some((val_tag, val_bytes, _)) = read_der_tlv(val_tlv) else {
                continue;
            };
            if matches!(val_tag, 0x0C | 0x13 | 0x14 | 0x16) {
                if let Ok(s) = std::str::from_utf8(val_bytes) {
                    let clean = s.trim();
                    if !clean.is_empty() {
                        if oid == OID_ATTR_ORG && org.is_none() {
                            org = Some(clean.chars().take(64).collect());
                        } else if oid == OID_ATTR_CN && cn.is_none() {
                            cn = Some(clean.chars().take(64).collect());
                        }
                    }
                }
            }
        }
    }
    org.or(cn)
}

fn parse_spki_key_and_horizon(spki: &[u8]) -> Option<(CertQuantumHorizon, LeafKeyAlgorithm)> {
    let (0x30, alg_id, spki_rest) = read_der_tlv(spki)? else {
        return None;
    };
    let (0x06, oid, alg_params) = read_der_tlv(alg_id)? else {
        return None;
    };

    if oid == OID_ED25519 {
        return Some((
            CertQuantumHorizon::ClassicalEccP256OrEd25519,
            LeafKeyAlgorithm::Ed25519,
        ));
    }
    if oid == OID_ED448 {
        return Some((
            CertQuantumHorizon::ClassicalEccP256OrEd25519,
            LeafKeyAlgorithm::Ed448,
        ));
    }
    if oid == OID_EC_PUBKEY {
        let curve = match read_der_tlv(alg_params) {
            Some((0x06, c_oid, _)) if c_oid == OID_CURVE_P256 => LeafKeyAlgorithm::EcdsaP256,
            Some((0x06, c_oid, _)) if c_oid == OID_CURVE_P384 => LeafKeyAlgorithm::EcdsaP384,
            Some((0x06, c_oid, _)) if c_oid == OID_CURVE_P521 => LeafKeyAlgorithm::EcdsaP521,
            _ => LeafKeyAlgorithm::EcdsaOther,
        };
        return Some((CertQuantumHorizon::ClassicalEccP256OrEd25519, curve));
    }
    if is_lamps_composite_oid(oid) {
        return Some((
            CertQuantumHorizon::TcvnMlDsaOrHashTree,
            LeafKeyAlgorithm::CompositeMlDsaEcdsa,
        ));
    }
    if oid.len() == 9 && oid.starts_with(OID_NIST_PQ_SIG_PREFIX) && (0x11..=0x1F).contains(&oid[8])
    {
        let key_alg = match oid[8] {
            0x11 => LeafKeyAlgorithm::MlDsa44,
            0x12 => LeafKeyAlgorithm::MlDsa65,
            0x13 => LeafKeyAlgorithm::MlDsa87,
            _ => LeafKeyAlgorithm::SlhDsa,
        };
        return Some((CertQuantumHorizon::TcvnMlDsaOrHashTree, key_alg));
    }
    if oid == OID_RSA_ENC || oid == OID_RSASSA_PSS {
        let (0x03, bit_str, _) = read_der_tlv(spki_rest)? else {
            return None;
        };
        let rsa_seq_bytes = bit_str.get(1..)?;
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
        let mut mod12: u16 = 0;
        for &b in modulus {
            mod12 = (mod12 * 256 + u16::from(b)) % 12;
        }
        let top16 = if modulus.len() >= 2 {
            u16::from_be_bytes([modulus[0], modulus[1]])
        } else {
            u16::from(first) << 8
        };
        // Shor Cuts (Dec 2026) §6.1 & Fig. 1(a): alpha = 3/4 starts at N/2^n = 9/16 (0x9000);
        // keys < 0x9000 come overwhelmingly from unconstrained n/2-bit primes (alpha = 1/2).
        let prime_policy = if top16 < 0x9000 {
            RsaPrimePolicy::UnconstrainedHalfBitPrimes
        } else {
            RsaPrimePolicy::Fips186OrTwoTopBits
        };
        // Shor Cuts Table 4 & Sect. 7: s=8 baseline uses 1,391 logical qubits when N == 1 (mod 12),
        // and 1,388 logical qubits when N != 1 (mod 12) for RSA-2048.
        let shor_cuts_logical_qubits = if (2048..=2560).contains(&bits) {
            if mod12 == 1 {
                1391
            } else {
                1388
            }
        } else {
            ((bits as u32 * 1388) / 2048).min(u16::MAX as u32) as u16
        };
        let horizon = match bits {
            0..=2047 => CertQuantumHorizon::RsaLegacySub2048,
            2048..=2560 => CertQuantumHorizon::Rsa2048Sub1MQubit,
            _ => CertQuantumHorizon::Rsa3072Or4096FalseMargin,
        };
        return Some((
            horizon,
            LeafKeyAlgorithm::Rsa {
                bits: bits.min(u16::MAX as usize) as u16,
                shor_cuts_logical_qubits,
                mod12_residue: mod12 as u8,
                prime_policy,
            },
        ));
    }
    None
}

/// Validates ITU-T X.509 Clause 9.8 Catalyst extension payloads (`subjectAltPublicKeyInfo`,
/// `altSignatureAlgorithm`, `altSignatureValue`) against ASN.1 DER structure and FIPS 204/205 sizes.
fn validate_catalyst_extensions(
    alt_spki_octets: Option<&[u8]>,
    alt_sig_alg_octets: Option<&[u8]>,
    alt_sig_val_octets: Option<&[u8]>,
) -> bool {
    let (Some(spki_ext), Some(sig_val_ext)) = (alt_spki_octets, alt_sig_val_octets) else {
        return false;
    };
    let Some((0x30, spki_body, _)) = read_der_tlv(spki_ext) else {
        return false;
    };
    let Some((0x30, alg_id, spki_rest)) = read_der_tlv(spki_body) else {
        return false;
    };
    let Some((0x06, spki_oid, _)) = read_der_tlv(alg_id) else {
        return false;
    };
    let Some((0x03, pk_bits, _)) = read_der_tlv(spki_rest) else {
        return false;
    };
    let Some((0x03, sig_bits, _)) = read_der_tlv(sig_val_ext) else {
        return false;
    };
    if pk_bits.first().copied() != Some(0) || sig_bits.first().copied() != Some(0) {
        return false;
    }
    if let Some(alg_ext) = alt_sig_alg_octets {
        let Some((0x30, sig_alg_body, _)) = read_der_tlv(alg_ext) else {
            return false;
        };
        if read_der_tlv(sig_alg_body).is_none_or(|(t, _, _)| t != 0x06) {
            return false;
        }
    }

    let pk_len = pk_bits.len().saturating_sub(1);
    let sig_len = sig_bits.len().saturating_sub(1);
    if pk_len == 0 || sig_len == 0 {
        return false;
    }

    if spki_oid.len() == 9 && spki_oid.starts_with(OID_NIST_PQ_SIG_PREFIX) {
        return match spki_oid[8] {
            0x11 => pk_len == 1312 && sig_len == 2420, // FIPS 204 ML-DSA-44
            0x12 => pk_len == 1952 && sig_len == 3309, // FIPS 204 ML-DSA-65
            0x13 => pk_len == 2592 && sig_len == 4627, // FIPS 204 ML-DSA-87
            0x14..=0x1F => pk_len >= 32 && sig_len >= 7856, // FIPS 205 SLH-DSA
            _ => true,
        };
    }
    true
}

struct ParsedSingleCert<'a> {
    issuer_raw: &'a [u8],
    subject_raw: &'a [u8],
    horizon: CertQuantumHorizon,
    leaf_key: LeafKeyAlgorithm,
    outer_sig_oid: &'a [u8],
    issuer_display: Option<String>,
    not_before_unix: Option<i64>,
    not_after_unix: Option<i64>,
    validity_days: Option<u32>,
    san_dns_count: u16,
    hybrid_mode: HybridCertMode,
    has_pqc_continuity_ext: bool,
}

fn parse_single_cert_der(cert_der: &[u8]) -> Option<ParsedSingleCert<'_>> {
    let (0x30, cert_body, _) = read_der_tlv(cert_der)? else {
        return None;
    };
    let (0x30, mut tbs, after_tbs) = read_der_tlv(cert_body)? else {
        return None;
    };
    let (0x30, outer_sig_alg, _) = read_der_tlv(after_tbs)? else {
        return None;
    };
    let (0x06, outer_sig_oid, _) = read_der_tlv(outer_sig_alg)? else {
        return None;
    };

    if tbs.first().copied() == Some(0xA0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber, signature
    let (_, _, rest) = read_der_tlv(tbs)?;
    let (_, _, rest) = read_der_tlv(rest)?;
    // issuer, validity, subject, subjectPublicKeyInfo
    let (0x30, issuer_raw, rest) = read_der_tlv(rest)? else {
        return None;
    };
    let (0x30, validity_raw, rest) = read_der_tlv(rest)? else {
        return None;
    };
    let (0x30, subject_raw, rest) = read_der_tlv(rest)? else {
        return None;
    };
    let (0x30, spki_raw, mut tail) = read_der_tlv(rest)? else {
        return None;
    };

    let (horizon, leaf_key) = parse_spki_key_and_horizon(spki_raw)?;
    let (not_before_unix, not_after_unix, validity_days) = match parse_validity_window(validity_raw)
    {
        Some((nb, na, days)) => (Some(nb), Some(na), Some(days)),
        None => (None, None, None),
    };
    let issuer_display = extract_x500_org_or_cn(issuer_raw);

    let mut san_dns_count: u16 = 0;
    let mut has_pqc_continuity_ext = false;
    let mut saw_catalyst_ext = false;
    let mut catalyst_critical = false;
    let mut alt_spki_octets: Option<&[u8]> = None;
    let mut alt_sig_alg_octets: Option<&[u8]> = None;
    let mut alt_sig_val_octets: Option<&[u8]> = None;

    let mut hybrid_mode = if is_lamps_composite_oid(outer_sig_oid)
        || matches!(leaf_key, LeafKeyAlgorithm::CompositeMlDsaEcdsa)
    {
        HybridCertMode::AtomicComposite
    } else if leaf_key.is_pqc_or_composite() {
        HybridCertMode::PurePqc
    } else {
        HybridCertMode::ClassicalStandard
    };

    while !tail.is_empty() {
        let Some((tag, body, next_tail)) = read_der_tlv(tail) else {
            break;
        };
        tail = next_tail;
        if tag == 0xA3 {
            if let Some((0x30, mut exts_seq, _)) = read_der_tlv(body) {
                while !exts_seq.is_empty() {
                    let Some((0x30, ext_item, next_ext)) = read_der_tlv(exts_seq) else {
                        break;
                    };
                    exts_seq = next_ext;
                    let Some((0x06, ext_oid, mut ext_rest)) = read_der_tlv(ext_item) else {
                        continue;
                    };
                    let mut critical = false;
                    if ext_rest.first().copied() == Some(0x01) {
                        if let Some((0x01, bool_b, r)) = read_der_tlv(ext_rest) {
                            critical = bool_b.first().copied().unwrap_or(0) != 0;
                            ext_rest = r;
                        }
                    }
                    let Some((0x04, octets, _)) = read_der_tlv(ext_rest) else {
                        continue;
                    };

                    if ext_oid == OID_EXT_SAN {
                        if let Some((0x30, mut gn_seq, _)) = read_der_tlv(octets) {
                            while !gn_seq.is_empty() {
                                let Some((gn_tag, _, next_gn)) = read_der_tlv(gn_seq) else {
                                    break;
                                };
                                gn_seq = next_gn;
                                if gn_tag == 0x82 {
                                    san_dns_count = san_dns_count.saturating_add(1);
                                }
                            }
                        }
                    } else if ext_oid == OID_EXT_CATALYST_ALT_SPKI {
                        saw_catalyst_ext = true;
                        catalyst_critical |= critical;
                        alt_spki_octets = Some(octets);
                    } else if ext_oid == OID_EXT_CATALYST_ALT_SIG_ALG {
                        saw_catalyst_ext = true;
                        catalyst_critical |= critical;
                        alt_sig_alg_octets = Some(octets);
                    } else if ext_oid == OID_EXT_CATALYST_ALT_SIG_VAL {
                        saw_catalyst_ext = true;
                        catalyst_critical |= critical;
                        alt_sig_val_octets = Some(octets);
                    } else if ext_oid == OID_EXT_CHAMELEON_DCD {
                        hybrid_mode = HybridCertMode::SeparableChameleon { critical };
                    } else if ext_oid == OID_EXT_RFC9763_RELATED {
                        hybrid_mode = HybridCertMode::SeparableRelatedRfc9763 { critical };
                    } else if ext_oid.len() == 8
                        && ext_oid.starts_with(OID_EXT_PQC_CONTINUITY_PREFIX)
                        && ext_oid[7] == 0x29
                    {
                        has_pqc_continuity_ext = true;
                    }
                }
            }
        }
    }

    if saw_catalyst_ext
        && !matches!(
            hybrid_mode,
            HybridCertMode::PurePqc | HybridCertMode::AtomicComposite
        )
    {
        hybrid_mode = if validate_catalyst_extensions(
            alt_spki_octets,
            alt_sig_alg_octets,
            alt_sig_val_octets,
        ) {
            HybridCertMode::SeparableCatalyst {
                critical: catalyst_critical,
            }
        } else {
            HybridCertMode::SeparableCatalystMalformed
        };
    }

    Some(ParsedSingleCert {
        issuer_raw,
        subject_raw,
        horizon,
        leaf_key,
        outer_sig_oid,
        issuer_display,
        not_before_unix,
        not_after_unix,
        validity_days,
        san_dns_count,
        hybrid_mode,
        has_pqc_continuity_ext,
    })
}

/// Backward-compatible single-leaf classifier.
#[must_use]
pub fn classify_leaf_cert_der(cert_der: &[u8]) -> Option<CertQuantumHorizon> {
    parse_single_cert_der(cert_der).map(|p| p.horizon)
}

/// Zero-allocation full-chain X.509 DER inspector accepting `&[CertificateDer<'_>]` or `&[&[u8]]` directly.
#[must_use]
pub fn inspect_cert_chain_der<C: AsRef<[u8]>>(
    certs: &[C],
) -> Option<(CertQuantumHorizon, X509ChainAssessment)> {
    inspect_cert_chain_der_at(certs, None)
}

/// Timestamp-aware full-chain X.509 DER inspector evaluating leaf algorithms, per-tier QUIC 3x byte waste,
/// CA/B Forum 2027 100-day lifespan readiness, ETRI §8.3 expiry lifecycle, and silent-promotion risks.
#[must_use]
pub fn inspect_cert_chain_der_at<C: AsRef<[u8]>>(
    certs: &[C],
    now_unix_secs: Option<i64>,
) -> Option<(CertQuantumHorizon, X509ChainAssessment)> {
    let first_der = certs.first()?.as_ref();
    let leaf = parse_single_cert_der(first_der)?;
    let leaf_bytes = first_der.len();

    let mut intermediate_bytes = 0usize;
    let mut bundled_root_bytes = 0usize;
    let mut all_issuers_pq = is_atomic_or_pure_pqc_sig_oid(leaf.outer_sig_oid);
    let mut any_issuer_checked = false;
    let mut any_cert_time_invalid = false;

    if let Some(now) = now_unix_secs {
        if leaf.not_before_unix.is_some_and(|nb| now < nb)
            || leaf.not_after_unix.is_some_and(|na| now > na)
        {
            any_cert_time_invalid = true;
        }
    }

    for (idx, cert_ref) in certs.iter().enumerate().skip(1) {
        let c_der = cert_ref.as_ref();
        if let Some(parsed) = parse_single_cert_der(c_der) {
            let is_self_issued = parsed.issuer_raw == parsed.subject_raw;
            if is_self_issued && idx + 1 == certs.len() {
                bundled_root_bytes = bundled_root_bytes.saturating_add(c_der.len());
            } else {
                intermediate_bytes = intermediate_bytes.saturating_add(c_der.len());
            }
            if let Some(now) = now_unix_secs {
                if parsed.not_before_unix.is_some_and(|nb| now < nb)
                    || parsed.not_after_unix.is_some_and(|na| now > na)
                {
                    any_cert_time_invalid = true;
                }
            }
            any_issuer_checked = true;
            if !is_atomic_or_pure_pqc_sig_oid(parsed.outer_sig_oid) {
                all_issuers_pq = false;
            }
        } else {
            intermediate_bytes = intermediate_bytes.saturating_add(c_der.len());
            all_issuers_pq = false;
        }
    }

    let leaf_has_pq_material = !matches!(
        leaf.hybrid_mode,
        HybridCertMode::ClassicalStandard | HybridCertMode::SeparableCatalystMalformed
    );
    let chain_pqc_scope = if !leaf_has_pq_material {
        ChainPqcScope::None
    } else if all_issuers_pq && any_issuer_checked {
        ChainPqcScope::FullChain
    } else if is_atomic_or_pure_pqc_sig_oid(leaf.outer_sig_oid) {
        ChainPqcScope::IssuingPath
    } else {
        ChainPqcScope::LeafOnlyClassicalIssuer
    };

    let silent_promotion_risk = matches!(
        leaf.hybrid_mode,
        HybridCertMode::SeparableCatalyst { critical: false }
            | HybridCertMode::SeparableChameleon { critical: false }
            | HybridCertMode::SeparableRelatedRfc9763 { critical: false }
    );

    // ETRI Guard: only atomic composite or pure PQC promotes `CertQuantumHorizon` to TcvnMlDsaOrHashTree.
    let effective_horizon = if matches!(
        leaf.hybrid_mode,
        HybridCertMode::PurePqc | HybridCertMode::AtomicComposite
    ) {
        CertQuantumHorizon::TcvnMlDsaOrHashTree
    } else {
        leaf.horizon
    };

    let days_remaining = match (now_unix_secs, leaf.not_after_unix) {
        (Some(now), Some(na)) => Some((na - now) / 86_400),
        _ => None,
    };

    Some((
        effective_horizon,
        X509ChainAssessment {
            leaf_key: leaf.leaf_key,
            sig_alg_label: format_sig_oid_label(leaf.outer_sig_oid).to_string(),
            issuer_display: leaf.issuer_display,
            validity_days: leaf.validity_days,
            days_remaining,
            is_time_expired_or_not_yet_valid: any_cert_time_invalid,
            exceeds_cabf_2027_100d_cap: leaf.validity_days.is_some_and(|d| d > 100),
            san_dns_count: leaf.san_dns_count,
            cert_count: certs.len().min(u8::MAX as usize) as u8,
            leaf_bytes,
            intermediate_bytes,
            bundled_root_bytes,
            hybrid_mode: leaf.hybrid_mode,
            chain_pqc_scope,
            silent_promotion_risk,
            has_pqc_continuity_ext: leaf.has_pqc_continuity_ext,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let n = body.len();
        let mut out = Vec::with_capacity(4 + n);
        out.push(tag);
        if n < 128 {
            out.push(n as u8);
        } else if n < 256 {
            out.push(0x81);
            out.push(n as u8);
        } else {
            out.push(0x82);
            out.push(((n >> 8) & 0xFF) as u8);
            out.push((n & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    /*
    fn build_synthetic_cert_der(
        spki_oid: &[u8],
        spki_params: &[u8],
        spki_key_raw: &[u8],
        sig_oid: &[u8],
        issuer_org: &str,
        subject_org: &str,
        nb: &[u8],
        na: &[u8],
        exts: &[u8],
    ) -> Vec<u8> {
        let ver = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, sig_oid));

        let mk_dn = |org: &str| -> Vec<u8> {
            let mut attr_body = der_tlv(0x06, OID_ATTR_ORG);
            attr_body.extend_from_slice(&der_tlv(0x0C, org.as_bytes()));
            der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &attr_body)))
        };

        let issuer = mk_dn(issuer_org);
        let mut val_seq = der_tlv(0x17, nb);
        val_seq.extend_from_slice(&der_tlv(0x17, na));
        let validity = der_tlv(0x30, &val_seq);
        let subject = mk_dn(subject_org);

        let mut alg_id_body = der_tlv(0x06, spki_oid);
        alg_id_body.extend_from_slice(spki_params);
        let mut bit_str = Vec::with_capacity(1 + spki_key_raw.len());
        bit_str.push(0x00);
        bit_str.extend_from_slice(spki_key_raw);
        let mut spki_body = der_tlv(0x30, &alg_id_body);
        spki_body.extend_from_slice(&der_tlv(0x03, &bit_str));
        let spki = der_tlv(0x30, &spki_body);

        let mut tbs_inner = Vec::new();
        for part in [&ver, &serial, &sig_alg, &issuer, &validity, &subject, &spki] {
            tbs_inner.extend_from_slice(part);
        }
        if !exts.is_empty() {
            tbs_inner.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, exts)));
        }
        let tbs = der_tlv(0x30, &tbs_inner);
        let sig_val = der_tlv(0x03, &[0x00, 0xAA, 0xBB, 0xCC, 0xDD]);

        let mut cert_inner = tbs;
        cert_inner.extend_from_slice(&sig_alg);
        cert_inner.extend_from_slice(&sig_val);
        der_tlv(0x30, &cert_inner)
    }
    */

    struct SyntheticCertSpec<'a> {
        spki_oid: &'a [u8],
        spki_params: &'a [u8],
        spki_key_raw: &'a [u8],
        sig_oid: &'a [u8],
        issuer_org: &'a str,
        subject_org: &'a str,
        nb: &'a [u8],
        na: &'a [u8],
        exts: &'a [u8],
    }

    fn build_synthetic_cert_der(spec: &SyntheticCertSpec<'_>) -> Vec<u8> {
        let ver = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, spec.sig_oid));

        let mk_dn = |org: &str| -> Vec<u8> {
            let mut attr_body = der_tlv(0x06, OID_ATTR_ORG);
            attr_body.extend_from_slice(&der_tlv(0x0C, org.as_bytes()));
            der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &attr_body)))
        };

        let issuer = mk_dn(spec.issuer_org);
        let mut val_seq = der_tlv(0x17, spec.nb);
        val_seq.extend_from_slice(&der_tlv(0x17, spec.na));
        let validity = der_tlv(0x30, &val_seq);
        let subject = mk_dn(spec.subject_org);

        let mut alg_id_body = der_tlv(0x06, spec.spki_oid);
        alg_id_body.extend_from_slice(spec.spki_params);
        let mut bit_str = Vec::with_capacity(1 + spec.spki_key_raw.len());
        bit_str.push(0x00);
        bit_str.extend_from_slice(spec.spki_key_raw);
        let mut spki_body = der_tlv(0x30, &alg_id_body);
        spki_body.extend_from_slice(&der_tlv(0x03, &bit_str));
        let spki = der_tlv(0x30, &spki_body);

        let mut tbs_inner = Vec::new();
        for part in [&ver, &serial, &sig_alg, &issuer, &validity, &subject, &spki] {
            tbs_inner.extend_from_slice(part);
        }
        if !spec.exts.is_empty() {
            tbs_inner.extend_from_slice(&der_tlv(0xA3, &der_tlv(0x30, spec.exts)));
        }
        let tbs = der_tlv(0x30, &tbs_inner);
        let sig_val = der_tlv(0x03, &[0x00, 0xAA, 0xBB, 0xCC, 0xDD]);

        let mut cert_inner = tbs;
        cert_inner.extend_from_slice(&sig_alg);
        cert_inner.extend_from_slice(&sig_val);
        der_tlv(0x30, &cert_inner)
    }

    #[test]
    fn kem_registry_is_consistent_across_all_descriptors() {
        for desc in KEM_AGILITY_REGISTRY {
            assert_eq!(
                TcvnKemStanding::from_iana_codepoint(desc.codepoint),
                desc.standing
            );
            assert_eq!(TcvnKemStanding::iana_name(desc.codepoint), desc.iana_name);
            assert_eq!(TcvnKemStanding::math_family(desc.codepoint), desc.family);
            let leg = NegotiatedKemLeg::from_codepoint(desc.codepoint);
            assert_eq!(leg.is_hybrid, desc.is_hybrid);
            assert_eq!(leg.standing, desc.standing);
        }
    }

    #[test]
    fn legacy_tls12_only_origin_projects_tls12_instead_of_false_unreachable() {
        let m = DualStackPqcMatrix {
            tls12_downgrade_accepted: TriState::Verified(true),
            ..Default::default()
        };
        assert_eq!(m.parity_verdict(), DualStackPqcParity::LegacyTls12Only);
        assert_eq!(m.transport_posture(), TlsTransportPosture::LegacyTls12Only);
        let proj = m.project_vn_browsers();
        assert_eq!(proj.chromium_131_plus, "TLS 1.2 (No TLS 1.3)");
        assert!(!proj.first_visit_h3_via_type65);
    }

    #[test]
    fn etri_policy_contract_prevents_silent_promotion_and_enforces_expiry_and_malformed_guards() {
        let catalyst_leaf = X509ChainAssessment {
            hybrid_mode: HybridCertMode::SeparableCatalyst { critical: false },
            chain_pqc_scope: ChainPqcScope::LeafOnlyClassicalIssuer,
            silent_promotion_risk: true,
            ..Default::default()
        };
        assert_eq!(
            catalyst_leaf.evaluate_contract(RelyingPartyPqcPolicy::P0Legacy),
            PqcContractVerdict::AcceptClassical
        );
        assert_eq!(
            catalyst_leaf.evaluate_contract(RelyingPartyPqcPolicy::P1Opportunistic),
            PqcContractVerdict::AcceptClassical
        );
        assert_eq!(
            catalyst_leaf.evaluate_contract(RelyingPartyPqcPolicy::P2HybridRequired),
            PqcContractVerdict::Indeterminate
        );

        let malformed_catalyst = X509ChainAssessment {
            hybrid_mode: HybridCertMode::SeparableCatalystMalformed,
            ..Default::default()
        };
        assert_eq!(
            malformed_catalyst.evaluate_contract(RelyingPartyPqcPolicy::P1Opportunistic),
            PqcContractVerdict::Reject
        );

        let mut atomic_composite = X509ChainAssessment {
            hybrid_mode: HybridCertMode::AtomicComposite,
            chain_pqc_scope: ChainPqcScope::FullChain,
            silent_promotion_risk: false,
            ..Default::default()
        };
        assert_eq!(
            atomic_composite.evaluate_contract(RelyingPartyPqcPolicy::P2HybridRequired),
            PqcContractVerdict::AcceptHybrid
        );

        // ETRI §8.3 Lifecycle Rule: expired hybrid chain must not return AcceptHybrid
        atomic_composite.is_time_expired_or_not_yet_valid = true;
        assert_eq!(
            atomic_composite.evaluate_contract(RelyingPartyPqcPolicy::P2HybridRequired),
            PqcContractVerdict::Reject
        );
    }

    #[test]
    fn asn1_time_parser_computes_exact_cabf_100d_validity_spans() {
        // 2026-12-28 00:00:00Z -> 2027-03-28 00:00:00Z = 90 days (<= 100d cap)
        let t0 = parse_asn1_time_unix(0x17, b"261228000000Z").unwrap();
        let t1 = parse_asn1_time_unix(0x17, b"270328000000Z").unwrap();
        assert_eq!((t1 - t0) / 86_400, 90);
    }

    #[test]
    fn full_chain_der_inspector_parses_p256_chameleon_oid_and_bundled_root() {
        let mut cham_ext = der_tlv(0x06, OID_EXT_CHAMELEON_DCD);
        cham_ext.extend_from_slice(&der_tlv(0x04, &[0x30, 0x00]));
        let ext_item = der_tlv(0x30, &cham_ext);

        /*
        let leaf = build_synthetic_cert_der(
            OID_EC_PUBKEY,
            &der_tlv(0x06, OID_CURVE_P256),
            &[0x04; 65],
            OID_ECDSA_SHA256,
            "Transvina ICA",
            "new.ap.vn",
            b"261201000000Z",
            b"270301000000Z",
            &ext_item,
        );
        let self_signed_root = build_synthetic_cert_der(
            OID_EC_PUBKEY,
            &der_tlv(0x06, OID_CURVE_P384),
            &[0x04; 97],
            OID_ECDSA_SHA384,
            "Transvina Root CA",
            "Transvina Root CA",
            b"250101000000Z",
            b"350101000000Z",
            &[],
        );
        */

        let p256_param = der_tlv(0x06, OID_CURVE_P256);
        let p384_param = der_tlv(0x06, OID_CURVE_P384);

        let leaf = build_synthetic_cert_der(&SyntheticCertSpec {
            spki_oid: OID_EC_PUBKEY,
            spki_params: &p256_param,
            spki_key_raw: &[0x04; 65],
            sig_oid: OID_ECDSA_SHA256,
            issuer_org: "Transvina ICA",
            subject_org: "new.ap.vn",
            nb: b"261201000000Z",
            na: b"270301000000Z",
            exts: &ext_item,
        });
        let self_signed_root = build_synthetic_cert_der(&SyntheticCertSpec {
            spki_oid: OID_EC_PUBKEY,
            spki_params: &p384_param,
            spki_key_raw: &[0x04; 97],
            sig_oid: OID_ECDSA_SHA384,
            issuer_org: "Transvina Root CA",
            subject_org: "Transvina Root CA",
            nb: b"250101000000Z",
            na: b"350101000000Z",
            exts: &[],
        });

        let now = parse_asn1_time_unix(0x17, b"261228000000Z").unwrap();
        let (horizon, audit) =
            inspect_cert_chain_der_at(&[leaf.as_slice(), self_signed_root.as_slice()], Some(now))
                .expect("synthetic chain should parse");

        assert_eq!(horizon, CertQuantumHorizon::ClassicalEccP256OrEd25519);
        assert_eq!(audit.leaf_key, LeafKeyAlgorithm::EcdsaP256);
        assert_eq!(
            audit.hybrid_mode,
            HybridCertMode::SeparableChameleon { critical: false }
        );
        assert!(audit.silent_promotion_risk);
        assert_eq!(audit.bundled_root_bytes, self_signed_root.len());
        assert_eq!(audit.validity_days, Some(90));
        assert!(!audit.exceeds_cabf_2027_100d_cap);
        assert_eq!(audit.days_remaining, Some(63));
        assert!(!audit.is_time_expired_or_not_yet_valid);
    }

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
        fn zero_copy_hrr_and_full_chain_der_parsers_never_panic_on_arbitrary_bytes(
            raw in prop::collection::vec(any::<u8>(), 0..768)
        ) {
            let _ = parse_hrr_selected_group(&raw);
            let _ = classify_leaf_cert_der(&raw);
            let slice: &[u8] = &raw;
            let _ = inspect_cert_chain_der_at(&[slice, slice], Some(1_798_500_000));
        }
    }
}
