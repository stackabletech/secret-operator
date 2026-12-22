//! Dynamically provisions TLS certificates

use std::{cmp::min, ops::Range};

use async_trait::async_trait;
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::{BigNum, MsbOption},
    conf::{Conf, ConfMethod},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
    x509::{
        X509Builder, X509NameBuilder,
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
            SubjectAlternativeName, SubjectKeyIdentifier,
        },
    },
};
use rand::RngExt as _;
use snafu::{OptionExt, ResultExt, Snafu, ensure};
use stackable_operator::{
    k8s_openapi::api::core::v1::Secret,
    kube::runtime::{
        events::{Event, EventType},
        reflector::ObjectRef,
    },
    shared::time::Duration,
};
use time::OffsetDateTime;

use crate::{
    backend::{
        ProvisionParts, ScopeAddressesError, SecretBackend, SecretBackendError, SecretContents,
        SecretVolumeSelector,
        pod_info::{Address, PodInfo},
        scope::SecretScope,
    },
    crd::v1alpha2,
    format::{SecretData, WellKnownSecretData, well_known},
    utils::{DateTimeOutOfBoundsError, iterator_try_concat_bytes, time_datetime_to_chrono},
};

mod ca;

/// Fraction of the active lifetime of a CA after which it is rotated.
// Use a fraction instead of a factor because [`Duration::mul`] is not defined for floating point
// numbers.
pub const CA_ROTATION_FRACTION: u32 = 2;

/// How long CA certificates should last for. Also used for calculating when they should be rotated.
pub const DEFAULT_CA_CERT_LIFETIME: Duration = Duration::from_days_unchecked(365);

/// Duration at the end of the CA certificate lifetime where no certificates signed by the CA
/// certificate may exist.
///
/// The CA certificate is not published anymore while in retirement to avoid that pods get almost
/// expired certificates.
///
/// see <https://github.com/stackabletech/secret-operator/issues/625>
pub const DEFAULT_CA_CERT_RETIREMENT_DURATION: Duration = Duration::from_hours_unchecked(1);

/// As the Pods will be evicted [`DEFAULT_CERT_RESTART_BUFFER`] before
/// the cert actually expires, this results in a restart in approx every 2 weeks,
/// which matches the rolling re-deploy of k8s nodes of e.g.:
/// * 1 week for IONOS
/// * 2 weeks for some on-prem k8s clusters
///
/// [`DEFAULT_MAX_CERT_LIFETIME`] must be less than `([DEFAULT_CA_CERT_LIFETIME] -
/// [DEFAULT_CA_CERT_RETIREMENT_DURATION]) / [CA_ROTATION_FACTOR] / 2`.
///
/// see the explanation in [`v1alpha2::AutoTlsBackend::max_certificate_lifetime`]
pub const DEFAULT_MAX_CERT_LIFETIME: Duration = Duration::from_days_unchecked(15);

/// Default lifetime of certs when no annotations are set on the Volume.
pub const DEFAULT_CERT_LIFETIME: Duration = Duration::from_hours_unchecked(24);

/// When a StatefulSet has many Pods (e.g. 80 HDFS datanodes or Trino workers) a rolling
/// redeployment can take multiple hours. When the certificates of all datanodes
/// expire approximately at the same time, only a certain number of Pods can be unavailable.
/// So they need to be restarted sequentially - combined with a graceful shutdown this can
/// take hours. To prevent expired certificates we need to evict them enough time in advance
/// - which is the purpose of the buffer.
pub const DEFAULT_CERT_RESTART_BUFFER: Duration = Duration::from_hours_unchecked(6);

/// We randomize the certificate lifetimes slightly, in order to avoid all pods of a set restarting/failing at the same time.
pub const DEFAULT_CERT_JITTER_FACTOR: f64 = 0.2;

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("failed to get addresses for scope {:?}", format!("{scope}")))]
    ScopeAddresses {
        source: ScopeAddressesError,
        scope: SecretScope,
    },

    #[snafu(display("failed to generate certificate key"))]
    GenerateKey { source: openssl::error::ErrorStack },

    #[snafu(display("failed to load CA"))]
    LoadCa {
        #[snafu(source(from(ca::Error, Box::new)))]
        source: Box<ca::Error>,
    },

    #[snafu(display("failed to pick a CA"))]
    PickCa { source: ca::GetCaError },

    #[snafu(display("failed to build certificate"))]
    BuildCertificate { source: openssl::error::ErrorStack },

    #[snafu(display("failed to serialize {tpe:?} certificate"))]
    SerializeCertificate {
        source: openssl::error::ErrorStack,
        tpe: CertType,
    },

    #[snafu(display("invalid certificate lifetime"))]
    InvalidCertLifetime { source: DateTimeOutOfBoundsError },

    #[snafu(display("retirement duration is not shorter than the CA certificate lifetime"))]
    RetirementDurationNotShorterThanCertificateLifetime {
        ca_certificate_lifetime: Duration,
        ca_certificate_retirement_duration: Duration,
    },

    #[snafu(display(
        "certificate expiring at {expires_at} would schedule the Pod to be restarted at {restart_at}, which is in the past (and we don't have a time machine (yet and/or anymore)). In case you request very short-lived certificates, you might also want to lower \"secrets.stackable.tech/backend.autotls.cert.restart-buffer\" (see our documentation)."
    ))]
    TooShortCertLifetimeRequiresTimeTravel {
        expires_at: OffsetDateTime,
        restart_at: OffsetDateTime,
    },

    #[snafu(display(
        "the newest CA in {secret_ref}, which can be used until {active_until}, retires too soon to issue usable certificates considering the configured restart buffer of {restart_buffer}, a CA with a later expiry must be added"
    ))]
    CaExpiresTooSoon {
        active_until: OffsetDateTime,
        restart_buffer: Duration,
        secret_ref: ObjectRef<Secret>,
    },

    #[snafu(display("invalid jitter factor {requested} requested, must be within {range:?}"))]
    JitterOutOfRange { requested: f64, range: Range<f64> },

    #[snafu(display(
        "the Pod has no ServiceAccount name, which is required by the annotation \"secrets.stackable.tech/backend.autotls.cert.service-account-spiffe-id-in-san\""
    ))]
    NoServiceAccountName,
}
type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug)]
pub enum CertType {
    Ca,
    Pod,
}

impl SecretBackendError for Error {
    fn grpc_code(&self) -> tonic::Code {
        match self {
            Error::ScopeAddresses { .. } => tonic::Code::Unavailable,
            Error::GenerateKey { .. } => tonic::Code::Internal,
            Error::LoadCa { source } => source.grpc_code(),
            Error::PickCa { source } => source.grpc_code(),
            Error::BuildCertificate { .. } => tonic::Code::FailedPrecondition,
            Error::SerializeCertificate { .. } => tonic::Code::FailedPrecondition,
            Error::InvalidCertLifetime { .. } => tonic::Code::Internal,
            Error::RetirementDurationNotShorterThanCertificateLifetime { .. } => {
                tonic::Code::InvalidArgument
            }
            Error::TooShortCertLifetimeRequiresTimeTravel { .. } => tonic::Code::InvalidArgument,
            Error::CaExpiresTooSoon { .. } => tonic::Code::FailedPrecondition,
            Error::JitterOutOfRange { .. } => tonic::Code::InvalidArgument,
            Error::NoServiceAccountName => tonic::Code::FailedPrecondition,
        }
    }

    fn secondary_object(&self) -> Option<ObjectRef<stackable_operator::kube::api::DynamicObject>> {
        match self {
            Error::ScopeAddresses { source, .. } => source.secondary_object(),
            Error::GenerateKey { .. } => None,
            Error::LoadCa { source } => source.secondary_object(),
            Error::PickCa { source } => source.secondary_object(),
            Error::BuildCertificate { .. } => None,
            Error::SerializeCertificate { .. } => None,
            Error::InvalidCertLifetime { .. } => None,
            Error::RetirementDurationNotShorterThanCertificateLifetime { .. } => None,
            Error::TooShortCertLifetimeRequiresTimeTravel { .. } => None,
            Error::CaExpiresTooSoon { secret_ref, .. } => Some(secret_ref.clone().erase()),
            Error::JitterOutOfRange { .. } => None,
            Error::NoServiceAccountName => None,
        }
    }
}

#[derive(Debug)]
pub struct TlsGenerate {
    ca_manager: ca::Manager,
    max_cert_lifetime: Duration,
    key_generation: v1alpha2::CertificateKeyGeneration,
}

impl TlsGenerate {
    /// Check if a signing CA has already been instantiated in a specified Kubernetes secret - if
    /// one is found the key is loaded and used for signing certs.
    /// If no current authority can be found, a new key pair and self signed certificate is created
    /// and stored for future use.
    /// This allows users to provide their own CA files, but also enables secret-operator to generate
    /// an independent self-signed CA.
    pub async fn get_or_create_k8s_certificate(
        client: &stackable_operator::client::Client,
        v1alpha2::AutoTlsCa {
            secret: ca_secret,
            auto_generate: auto_generate_ca,
            ca_certificate_lifetime,
            ca_certificate_retirement_duration,
            key_generation,
        }: &v1alpha2::AutoTlsCa,
        additional_trust_roots: &[v1alpha2::AdditionalTrustRoot],
        max_cert_lifetime: Duration,
    ) -> Result<Self> {
        ensure!(
            ca_certificate_retirement_duration < ca_certificate_lifetime,
            RetirementDurationNotShorterThanCertificateLifetimeSnafu {
                ca_certificate_lifetime: *ca_certificate_lifetime,
                ca_certificate_retirement_duration: *ca_certificate_retirement_duration
            }
        );

        let active_ca_certificate_lifetime =
            *ca_certificate_lifetime - *ca_certificate_retirement_duration;

        // Safe maximum certificate lifetime that ensures that the lifetimes of two certificates do
        // not overlap if their issuer certificates are not known to each other.
        //
        // For instance, if the `active_ca_certificate_lifetime` is 20 days, then it is rotated
        // after 10 days (= active_ca_certificate_lifetime / CA_ROTATION_FRACTION). Let us assume
        // that `max_cert_lifetime` is 6 days (> 10 days / 2). If pod 1 is generated on day 9, it
        // can be alive until day 15 and only knows CA 1. If pod 2 is generated on day 15, its
        // certificate is signed by CA 2 because CA 1 expires while pod 2 is alive. On day 15, pod
        // 1 would not be able to communicate with pod 2 because it has no knowledge of CA 2. To
        // ensure, that the lifetimes of these two pods cannot overlap, the
        // `safe_max_cert_lifetime` is the half of the 10 days (= active_ca_certificate_lifetime /
        // CA_ROTATION_FRACTION / 2).
        let safe_max_cert_lifetime = active_ca_certificate_lifetime / CA_ROTATION_FRACTION / 2;

        if max_cert_lifetime > safe_max_cert_lifetime {
            tracing::warn!(%max_cert_lifetime, %safe_max_cert_lifetime, "maxCertificateLifetime is longer than (caCertificateLifetime - caCertificateRetirementDuration) / {} and will be capped", CA_ROTATION_FRACTION * 2);
        }

        let max_cert_lifetime = min(max_cert_lifetime, safe_max_cert_lifetime);

        Ok(Self {
            ca_manager: ca::Manager::load_or_create(
                client,
                ca_secret,
                additional_trust_roots,
                &ca::Config {
                    manage_ca: *auto_generate_ca,
                    ca_certificate_lifetime: *ca_certificate_lifetime,
                    ca_certificate_retirement_duration: *ca_certificate_retirement_duration,
                    rotate_if_ca_expires_before: Some(
                        active_ca_certificate_lifetime / CA_ROTATION_FRACTION,
                    ),
                    key_generation: key_generation.clone(),
                },
            )
            .await
            .context(LoadCaSnafu)?,
            max_cert_lifetime,
            key_generation: key_generation.clone(),
        })
    }
}

#[async_trait]
impl SecretBackend for TlsGenerate {
    type Error = Error;

    /// Generate a key pair and sign it with the CA key.
    /// Then add the ca certificate and return these files for provisioning to the volume.
    async fn get_secret_data(
        &self,
        selector: &SecretVolumeSelector,
        pod_info: PodInfo,
    ) -> Result<SecretContents, Self::Error> {
        let now = OffsetDateTime::now_utc();
        let not_before = now - Duration::from_minutes_unchecked(5);

        // Extract and convert consumer input from the Volume annotations.
        let cert_lifetime = selector.autotls_cert_lifetime;
        let cert_restart_buffer = selector.autotls_cert_restart_buffer;

        // We need to check that the cert lifetime it is not longer than allowed,
        // by capping it to the maximum configured at the SecretClass.
        let cert_lifetime = if cert_lifetime > self.max_cert_lifetime {
            tracing::info!(
                certificate.lifetime.requested = %cert_lifetime,
                certificate.lifetime.maximum = %self.max_cert_lifetime,
                certificate.lifetime = %self.max_cert_lifetime,
                "Pod requested a certificate to have a longer lifetime than the configured maximum, reducing",
            );
            self.max_cert_lifetime
        } else {
            cert_lifetime
        };

        // A certificate cannot outlive the CA that signs it. Cap the certificate lifetime to how
        // long the newest CA may still sign certificates. This mostly affects user-provided CAs.
        let cert_lifetime_cap =
            cert_lifetime_cap_by_ca(cert_lifetime, self.ca_manager.newest_ca_active_until(), now);
        let (cert_lifetime, lifetime_reduced_event) = match cert_lifetime_cap {
            Some(remaining_ca_lifetime) => {
                tracing::warn!(
                    pod = %pod_info.pod_ref(),
                    ca.secret = %self.ca_manager.source_secret(),
                    certificate.lifetime.requested = %cert_lifetime,
                    ca.active_until = %(now + remaining_ca_lifetime),
                    "The newest CA retires before the requested Pod certificate lifetime ends, reducing the lifetime",
                );

                let event = Event {
                    type_: EventType::Warning,
                    reason: "CertificateLifetimeReduced".to_owned(),
                    note: Some(format!(
                        "The certificate expiry was capped at {active_until}, because the newest CA for SecretClass {class} can only sign certificates until then",
                        active_until = now + remaining_ca_lifetime,
                        class = selector.class,
                    )),
                    action: "ProvisionSecret".to_owned(),
                    secondary: Some(self.ca_manager.source_secret().clone().into()),
                };

                (remaining_ca_lifetime, Some(event))
            }
            None => (cert_lifetime, None),
        };

        // Jitter the certificate lifetimes
        let jitter_factor_cap = selector.autotls_cert_jitter_factor;
        let jitter_factor_allowed_range = 0.0..1.0;
        if !jitter_factor_allowed_range.contains(&jitter_factor_cap) {
            return JitterOutOfRangeSnafu {
                requested: jitter_factor_cap,
                range: jitter_factor_allowed_range,
            }
            .fail();
        }
        let jitter_factor = rand::rng().random_range(0.0..jitter_factor_cap);
        let jitter_amount = Duration::from(cert_lifetime.mul_f64(jitter_factor));
        let unjittered_cert_lifetime = cert_lifetime;
        let cert_lifetime = cert_lifetime - jitter_amount;

        tracing::info!(
            certificate.lifetime.requested = %unjittered_cert_lifetime,
            certificate.lifetime.jitter = %jitter_amount,
            certificate.lifetime.jitter.factor = jitter_factor,
            certificate.lifetime.jitter.factor.cap = jitter_factor_cap,
            certificate.lifetime = %cert_lifetime,
            "Applying jitter to certificate lifetime",
        );

        let not_after = now + cert_lifetime;
        let expire_pod_after = not_after - cert_restart_buffer;
        if expire_pod_after <= now {
            match cert_lifetime_cap {
                Some(remaining_ca_lifetime) => CaExpiresTooSoonSnafu {
                    active_until: now + remaining_ca_lifetime,
                    restart_buffer: cert_restart_buffer,
                    secret_ref: self.ca_manager.source_secret().clone(),
                }
                .fail()?,
                None => TooShortCertLifetimeRequiresTimeTravelSnafu {
                    expires_at: not_after,
                    restart_at: expire_pod_after,
                }
                .fail()?,
            }
        }

        let ca = self
            .ca_manager
            .find_certificate_authority_for_signing(not_after)
            .context(PickCaSnafu)?;

        // Only run leaf certificate generation if it was requested based on the
        // secret volume selector. Otherwise only a ca.crt file as a PEM envelope
        // will be available (to be mounted).
        let (certificate_pem, key_pem) = match selector.provision_parts {
            ProvisionParts::Public => (None, None),
            ProvisionParts::PublicPrivate => {
                let conf = Conf::new(ConfMethod::default())
                    .expect("failed to initialize OpenSSL configuration");

                let pod_key_length = match self.key_generation {
                    v1alpha2::CertificateKeyGeneration::Rsa { length } => length,
                };

                let pod_key = Rsa::generate(pod_key_length)
                    .and_then(PKey::try_from)
                    .context(GenerateKeySnafu)?;

                let mut addresses = Vec::new();
                for scope in &selector.scope {
                    addresses.extend(
                        selector
                            .scope_addresses(&pod_info, scope)
                            .context(ScopeAddressesSnafu { scope })?,
                    );
                }
                for address in &mut addresses {
                    if let Address::Dns(dns) = address {
                        // Turn FQDNs into bare domain names by removing the trailing dot
                        if dns.ends_with('.') {
                            dns.pop();
                        }
                    }
                }

                let domain_components = if selector.autotls_cert_domain_components_in_subject_dn {
                    [
                        Some(pod_info.pod_name.as_str()),
                        pod_info.service_name.as_deref(),
                        Some(&pod_info.namespace),
                        Some("svc"),
                    ]
                    .into_iter()
                    .flatten()
                    .chain(pod_info.kubernetes_cluster_domain.split('.'))
                    .collect()
                } else {
                    vec![]
                };

                let service_account_spiffe_id =
                    if selector.autotls_cert_service_account_spiffe_id_in_san {
                        let service_account_name = pod_info
                            .service_account_name
                            .as_deref()
                            .context(NoServiceAccountNameSnafu)?;
                        Some(spiffe_id(
                            &pod_info.kubernetes_cluster_domain,
                            &pod_info.namespace,
                            service_account_name,
                        ))
                    } else {
                        None
                    };

                let pod_cert = X509Builder::new()
                    .and_then(|mut x509| {
                        let subject_name = X509NameBuilder::new()
                            .and_then(|mut name| {
                                name.append_entry_by_nid(
                                    Nid::COMMONNAME,
                                    "generated certificate for pod",
                                )?;
                                for domain_component in domain_components {
                                    name.append_entry_by_nid(
                                        Nid::DOMAINCOMPONENT,
                                        domain_component,
                                    )?;
                                }
                                Ok(name)
                            })?
                            .build();
                        x509.set_subject_name(&subject_name)?;
                        x509.set_issuer_name(ca.certificate.subject_name())?;
                        x509.set_not_before(
                            Asn1Time::from_unix(not_before.unix_timestamp())?.as_ref(),
                        )?;
                        x509.set_not_after(
                            Asn1Time::from_unix(not_after.unix_timestamp())?.as_ref(),
                        )?;
                        x509.set_pubkey(&pod_key)?;
                        x509.set_version(
                            3 - 1, // zero-indexed
                        )?;
                        let mut serial = BigNum::new()?;
                        serial.rand(64, MsbOption::MAYBE_ZERO, false)?;
                        x509.set_serial_number(Asn1Integer::from_bn(&serial)?.as_ref())?;
                        let ctx = x509.x509v3_context(Some(&ca.certificate), Some(&conf));
                        let mut exts = vec![
                            BasicConstraints::new().critical().build()?,
                            KeyUsage::new()
                                .key_encipherment()
                                .digital_signature()
                                .build()?,
                            ExtendedKeyUsage::new()
                                .server_auth()
                                .client_auth()
                                .build()?,
                            SubjectKeyIdentifier::new().build(&ctx)?,
                            AuthorityKeyIdentifier::new()
                                .issuer(true)
                                .keyid(true)
                                .build(&ctx)?,
                        ];
                        let mut san_ext = SubjectAlternativeName::new();
                        san_ext.critical();
                        let mut has_san = false;
                        for addr in addresses {
                            has_san = true;
                            match addr {
                                Address::Dns(dns) => san_ext.dns(&dns),
                                Address::Ip(ip) => san_ext.ip(&ip.to_string()),
                            };
                        }
                        if let Some(spiffe_id) = &service_account_spiffe_id {
                            has_san = true;
                            san_ext.uri(spiffe_id);
                        }
                        if has_san {
                            exts.push(san_ext.build(&ctx)?);
                        }
                        for ext in exts {
                            x509.append_extension(ext)?;
                        }
                        x509.sign(&ca.private_key, MessageDigest::sha256())?;
                        Ok(x509)
                    })
                    .context(BuildCertificateSnafu)?
                    .build();

                let certificate_pem = pod_cert
                    .to_pem()
                    .context(SerializeCertificateSnafu { tpe: CertType::Pod })?;
                let key_pem = pod_key
                    .private_key_to_pem_pkcs8()
                    .context(SerializeCertificateSnafu { tpe: CertType::Pod })?;

                (Some(certificate_pem), Some(key_pem))
            }
        };

        let ca_pem =
            iterator_try_concat_bytes(self.ca_manager.trust_roots(now).into_iter().map(|ca| {
                ca.to_pem()
                    .context(SerializeCertificateSnafu { tpe: CertType::Ca })
            }))?;

        Ok(
            SecretContents::new(SecretData::WellKnown(WellKnownSecretData::TlsPem(
                well_known::TlsPem {
                    certificate_pem,
                    key_pem,
                    ca_pem,
                },
            )))
            .expires_after(
                time_datetime_to_chrono(expire_pod_after).context(InvalidCertLifetimeSnafu)?,
            )
            .events(lifetime_reduced_event),
        )
    }

    async fn get_trust_data(
        &self,
        _selector: &super::TrustSelector,
    ) -> Result<SecretContents, Self::Error> {
        let now = OffsetDateTime::now_utc();
        let active_trust_roots = self.ca_manager.trust_roots(now);
        let pems = active_trust_roots.into_iter().map(|ca| {
            ca.to_pem()
                .context(SerializeCertificateSnafu { tpe: CertType::Ca })
        });
        let concatenated_pem = iterator_try_concat_bytes(pems)?;

        Ok(SecretContents::new(SecretData::WellKnown(
            WellKnownSecretData::TlsPem(well_known::TlsPem {
                ca_pem: concatenated_pem,
                certificate_pem: None,
                key_pem: None,
            }),
        )))
    }
}

/// Returns the reduced lifetime of a Pod certificate, so that the newest CA can still
/// sign it, i.e. the newest CA's remaining lifetime if it's shorter than `cert_lifetime`.
///
/// Returns [`None`] if no reduction is needed or reduction is not possible
/// (i.e. missing/retired CA).
fn cert_lifetime_cap_by_ca(
    cert_lifetime: Duration,
    newest_ca_active_until: Option<OffsetDateTime>,
    cert_issued_at: OffsetDateTime,
) -> Option<Duration> {
    let remaining_ca_lifetime = newest_ca_active_until
        .and_then(|active_until| std::time::Duration::try_from(active_until - cert_issued_at).ok())
        .map(Duration::from)?;
    (cert_lifetime > remaining_ca_lifetime).then_some(remaining_ca_lifetime)
}

/// Returns the SPIFFE ID of a ServiceAccount, using the Kubernetes cluster domain as the
/// trust domain: `spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>`.
fn spiffe_id(cluster_dAgromain: &str, namespace: &str, service_account: &str) -> String {
    // SPIFFE requires a lowercase trust domain without a trailing dot
    let trust_domain = cluster_domain.trim_end_matches('.').to_lowercase();
    format!("spiffe://{trust_domain}/ns/{namespace}/sa/{service_account}")
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2025-01-01 00:00 UTC);
    const CERT_LIFETIME: Duration = Duration::from_days_unchecked(15);

    #[rstest]
    #[case::ca_expires_before_cert(
        NOW + Duration::from_days_unchecked(10),
        Some(Duration::from_days_unchecked(10))
    )]
    #[case::ca_expires_together_with_cert(NOW + CERT_LIFETIME, None)]
    #[case::ca_retires_now(NOW, Some(Duration::from_secs(0)))]
    #[case::ca_already_retired(NOW - Duration::from_hours_unchecked(1), None)]
    fn cert_lifetime_cap(
        #[case] newest_ca_active_until: OffsetDateTime,
        #[case] expected_cap: Option<Duration>,
    ) {
        assert_eq!(
            cert_lifetime_cap_by_ca(CERT_LIFETIME, Some(newest_ca_active_until), NOW),
            expected_cap
        );
    }

    #[rstest]
    #[case::default_cluster_domain("cluster.local")]
    #[case::trailing_dot("cluster.local.")]
    #[case::uppercase("Cluster.LOCAL")]
    fn spiffe_id(#[case] cluster_domain: &str) {
        assert_eq!(
            super::spiffe_id(cluster_domain, "my-namespace", "my-service-account"),
            "spiffe://cluster.local/ns/my-namespace/sa/my-service-account"
        );
    }
}
