//! Throwaway PKI for tests: a CA, operator leaves and PEM renderings. Keys live in memory and in the test's own temp
//! files; nothing here is a real credential.

use base64::Engine;

/// A CA (root or intermediate) that can issue certificates.
pub struct Ca {
    der: Vec<u8>,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

/// A client-auth leaf with the chain a client presents and its key.
pub struct Leaf {
    /// The leaf's DER.
    pub der: Vec<u8>,
    /// PEM chain, leaf first, then any intermediates.
    pub chain_pem: String,
    /// PKCS#8 private key, PEM.
    pub key_pem: String,
}

fn ca_params(cn: &str) -> Result<rcgen::CertificateParams, rcgen::Error> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(rcgen::DnType::CommonName, cn);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    Ok(params)
}

impl Ca {
    /// A self-signed root.
    ///
    /// # Errors
    /// Key generation or signing failed.
    pub fn root(cn: &str) -> Result<Self, rcgen::Error> {
        let key = rcgen::KeyPair::generate()?;
        let params = ca_params(cn)?;
        let der = params.self_signed(&key)?.der().to_vec();
        Ok(Self {
            der,
            issuer: rcgen::Issuer::new(params, key),
        })
    }

    /// An intermediate CA signed by this one.
    ///
    /// # Errors
    /// Key generation or signing failed.
    pub fn intermediate(&self, cn: &str) -> Result<Self, rcgen::Error> {
        let key = rcgen::KeyPair::generate()?;
        let params = ca_params(cn)?;
        let der = params.signed_by(&key, &self.issuer)?.der().to_vec();
        Ok(Self {
            der,
            issuer: rcgen::Issuer::new(params, key),
        })
    }

    /// This CA's certificate, PEM (what a server lists as a client trust root).
    #[must_use]
    pub fn cert_pem(&self) -> String {
        pem("CERTIFICATE", &self.der)
    }

    /// A client-auth leaf carrying the URI SANs `uris`; `edit` adjusts the parameters before signing (for example the
    /// validity window). `chain` is appended to the leaf in the returned PEM chain, for intermediates.
    ///
    /// # Errors
    /// A URI is not valid, or key generation or signing failed.
    pub fn issue(
        &self,
        uris: &[&str],
        chain: &[&Ca],
        edit: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> Result<Leaf, rcgen::Error> {
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(rcgen::DnType::CommonName, "leaf");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        for uri in uris {
            params.subject_alt_names.push(rcgen::SanType::URI((*uri).try_into()?));
        }
        edit(&mut params);
        let der = params.signed_by(&key, &self.issuer)?.der().to_vec();
        let mut chain_pem = pem("CERTIFICATE", &der);
        for ca in chain {
            chain_pem.push_str(&ca.cert_pem());
        }
        Ok(Leaf {
            der,
            chain_pem,
            key_pem: pem("PRIVATE KEY", &key.serialize_der()),
        })
    }

    /// A leaf whose one SAN is the operator URI `uri`.
    ///
    /// # Errors
    /// As [`Ca::issue`].
    pub fn operator(&self, uri: &str) -> Result<Leaf, rcgen::Error> {
        self.issue(&[uri], &[], |_| {})
    }
}

/// One PEM section: `label` around the base64 of `der`.
#[must_use]
pub fn pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
        .collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}
