"""Versioned authoritative standards reference library for grounded AI explanations."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ReferenceSource:
    ref_id: str
    title: str
    publisher: str
    year_or_date: str
    url: str
    key_guidance: str


REFERENCE_SET_VERSION = "2026.12.01"

REFERENCE_LIBRARY: dict[str, ReferenceSource] = {
    "NIST-IR-8547": ReferenceSource(
        ref_id="NIST-IR-8547",
        title="NIST IR 8547: Transition to Post-Quantum Cryptography Standards",
        publisher="NIST",
        year_or_date="October 2026",
        url="https://csrc.nist.gov/pubs/ir/8547/final",
        key_guidance=(
            "Guides transition away from quantum-vulnerable public-key schemes (RSA, ECDSA, ECDH, EdDSA) "
            "toward standardized PQC schemes; symmetric primitives like AES-256 are not broken by Shor's algorithm."
        ),
    ),
    "NIST-FIPS-203": ReferenceSource(
        ref_id="NIST-FIPS-203",
        title="NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)",
        publisher="NIST",
        year_or_date="13 August 2024",
        url="https://csrc.nist.gov/pubs/fips/203/final",
        key_guidance=(
            "Standardizes ML-KEM (512, 768, 1024) for post-quantum shared-secret key establishment. "
            "ML-KEM does not directly encrypt bulk data or replace AES."
        ),
    ),
    "NIST-FIPS-204": ReferenceSource(
        ref_id="NIST-FIPS-204",
        title="NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)",
        publisher="NIST",
        year_or_date="13 August 2024",
        url="https://csrc.nist.gov/pubs/fips/204/final",
        key_guidance=(
            "Standardizes ML-DSA (44, 65, 87) for digital signatures and authentication; "
            "does not replace key-exchange mechanisms."
        ),
    ),
    "NIST-FIPS-205": ReferenceSource(
        ref_id="NIST-FIPS-205",
        title="NIST FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)",
        publisher="NIST",
        year_or_date="13 August 2024",
        url="https://csrc.nist.gov/pubs/fips/205/final",
        key_guidance=(
            "Standardizes stateless hash-based signatures (SLH-DSA) as an alternative signature family "
            "with larger signature sizes and conservative hash-based assumptions."
        ),
    ),
    "NIST-NCCOE-PQC": ReferenceSource(
        ref_id="NIST-NCCOE-PQC",
        title="NIST NCCoE Migration to Post-Quantum Cryptography Project & FAQ",
        publisher="NIST NCCoE",
        year_or_date="November 2026",
        url="https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc",
        key_guidance=(
            "Emphasizes staged discovery, cryptographic inventory, prioritisation by data sensitivity/lifetime, "
            "interoperability testing, and hybrid/phased migration validation."
        ),
    ),
    "NIST-CSWP-39": ReferenceSource(
        ref_id="NIST-CSWP-39",
        title="NIST CSWP 39: Considerations for Achieving Crypto Agility",
        publisher="NIST",
        year_or_date="2024",
        url="https://csrc.nist.gov/pubs/cswp/39/considerations-for-achieving-crypto-agility/final",
        key_guidance=(
            "Recommends modular cryptographic abstractions, explicit inventory, and avoiding hardcoded "
            "algorithm assumptions so schemes can transition with controlled disruption."
        ),
    ),
    "ECMA-424-CBOM": ReferenceSource(
        ref_id="ECMA-424-CBOM",
        title="ECMA-424 (2nd ed.): CycloneDX Bill of Materials / Cryptography Bill of Materials",
        publisher="Ecma International / OWASP CycloneDX",
        year_or_date="December 2025",
        url="https://cyclonedx.org/capabilities/cbom/",
        key_guidance=(
            "Defines structured machine-readable representation of cryptographic assets, parameters, "
            "evidence locations, and dependency relationships."
        ),
    ),
    "OWASP-CRYPTO-STORAGE": ReferenceSource(
        ref_id="OWASP-CRYPTO-STORAGE",
        title="OWASP Cryptographic Storage Cheat Sheet",
        publisher="OWASP",
        year_or_date="2025",
        url="https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
        key_guidance=(
            "Advises avoiding deprecated algorithms (DES, 3DES, RC4, MD5, SHA-1, ECB, RSA < 2048, PKCS#1 v1.5) "
            "and never hardcoding private keys or secrets in source repositories."
        ),
    ),
}


def get_references(ref_ids: list[str]) -> list[ReferenceSource]:
    return [REFERENCE_LIBRARY[rid] for rid in ref_ids if rid in REFERENCE_LIBRARY]
