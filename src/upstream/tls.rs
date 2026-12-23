use std::{net::IpAddr, sync::Arc};

use hyper::Request;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::{Client, ResponseFuture, connect::HttpConnector};
use n0_error::{Result, StdResultExt};
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use rustls_platform_verifier::BuilderVerifierExt;

use super::{RequestBody, TimedConnector, pooled_client, tcp_connector};

/// TLS settings for connections to origins marked with [`Origin::with_tls`].
///
/// # Examples
///
/// A local dev server with a self-signed certificate:
///
/// ```
/// use iroh_proxy_utils::upstream::{AcceptAll, OriginTls, UpstreamProxy};
///
/// # fn main() -> n0_error::Result<()> {
/// let tls = OriginTls::platform()?.danger_accept_invalid_loopback_certs();
/// let proxy = UpstreamProxy::new(AcceptAll).with_origin_tls(tls);
/// # Ok(())
/// # }
/// ```
///
/// [`Origin::with_tls`]: crate::upstream::Origin::with_tls
#[derive(Debug, Clone)]
pub struct OriginTls {
    config: Arc<ClientConfig>,
    loopback_config: Option<Arc<ClientConfig>>,
}

impl OriginTls {
    /// Returns settings verifying origin certificates with the platform's verifier.
    ///
    /// This trusts what the operating system trusts, such as the CA of `mkcert`.
    /// The crypto provider is the process default if one is installed, else
    /// [`iroh::tls::default_provider`].
    ///
    /// # Errors
    ///
    /// If the platform's certificate verifier fails to load, or the crypto
    /// provider supports no safe TLS version.
    pub fn platform() -> Result<Self> {
        let provider = CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(iroh::tls::default_provider);
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .anyerr()?
            .with_platform_verifier()
            .std_context("failed to load the platform's certificate verifier")?
            .with_no_client_auth();
        Ok(Arc::new(config).into())
    }

    /// Disables certificate verification for origins at `localhost` or a loopback address.
    ///
    /// Local dev servers often use self-signed certificates. Origins elsewhere
    /// are still verified.
    pub fn danger_accept_invalid_loopback_certs(mut self) -> Self {
        let mut config = ClientConfig::clone(&self.config);
        let verifier = AcceptAnyCertVerifier(config.crypto_provider().clone());
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(verifier));
        self.loopback_config = Some(Arc::new(config));
        self
    }
}

impl From<Arc<ClientConfig>> for OriginTls {
    /// Uses `config` for every origin, for example to trust a private CA.
    fn from(config: Arc<ClientConfig>) -> Self {
        Self {
            config,
            loopback_config: None,
        }
    }
}

/// The pooled clients for TLS origins.
#[derive(Debug, Clone)]
pub(super) struct TlsClients {
    verified: Client<TimedConnector<HttpsConnector<HttpConnector>>, RequestBody>,
    /// The client for origins on loopback, if their certificates are not verified.
    loopback: Option<Client<TimedConnector<HttpsConnector<HttpConnector>>, RequestBody>>,
}

impl TlsClients {
    /// Returns pooled clients connecting with the settings of `tls`.
    pub(super) fn new(tls: OriginTls) -> Self {
        let client = |config| pooled_client(TimedConnector::new(tls_connector(config)));
        Self {
            verified: client(tls.config),
            loopback: tls.loopback_config.map(client),
        }
    }

    /// Sends `request` over TLS.
    pub(super) fn request(&self, request: Request<RequestBody>) -> ResponseFuture {
        let is_loopback = request.uri().host().is_some_and(is_loopback);
        let client = self.loopback.as_ref().filter(|_| is_loopback);
        client.unwrap_or(&self.verified).request(request)
    }
}

/// Returns a connector for TLS connections to origins, verified with `config`.
fn tls_connector(config: Arc<ClientConfig>) -> HttpsConnector<HttpConnector> {
    let mut connector = tcp_connector();
    connector.enforce_http(false);
    HttpsConnector::from((connector, config))
}

/// Returns whether `host` is `localhost` or a loopback address.
fn is_loopback(host: &str) -> bool {
    let ip = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || ip
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// A verifier accepting any certificate, while still checking handshake signatures.
#[derive(Debug)]
struct AcceptAnyCertVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use http::Request;
    use n0_error::{Result, StdResultExt};
    use n0_future::task::AbortOnDropHandle;
    use tokio::net::TcpListener;
    use tokio_util::future::FutureExt;

    use super::{
        OriginTls, RequestBody, TimedConnector, is_loopback, pooled_client, tls_connector,
    };

    #[tokio::test]
    async fn test_connect_timeout_covers_the_tls_handshake() -> Result {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let _silent_origin = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut accepted = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                accepted.push(stream);
            }
        }));
        let connector = TimedConnector {
            inner: tls_connector(OriginTls::platform()?.config),
            timeout: Duration::from_millis(200),
        };
        let request = Request::get(format!("https://{addr}/"))
            .body(RequestBody::default())
            .anyerr()?;
        let response = pooled_client(connector)
            .request(request)
            .timeout(Duration::from_secs(5))
            .await
            .anyerr()?;
        let err = response.expect_err("the origin never answers the handshake");
        assert!(err.is_connect(), "{err:?}");
        Ok(())
    }

    #[test]
    fn test_is_loopback() {
        for host in [
            "localhost",
            "LocalHost",
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "[::1]",
        ] {
            assert!(is_loopback(host), "{host}");
        }
        for host in ["site.example", "localhost.example", "10.0.0.1", "[::2]"] {
            assert!(!is_loopback(host), "{host}");
        }
    }
}
