use crate::protocol::Connection;
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reqwest::{redirect::Policy, Certificate, Client};
use std::{
    borrow::Cow,
    fs::{File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::{Host, Url};

const MAX_CONNECTION_BYTES: u64 = 32 * 1024;
/// Reserved name used only with a per-client address override and the host's pinned certificate.
pub(crate) const ROUTED_TLS_NAME: &str = "winremote-peer.invalid";

impl Connection {
    pub fn request_endpoint(&self) -> Cow<'_, str> {
        request_endpoint(
            &self.endpoint,
            self.alternate_route,
            self.relay_name.as_deref(),
        )
    }

    pub(crate) fn reached_endpoint(&self) -> Cow<'_, str> {
        match self.alternate_route {
            Some(address) => format!("https://{address}").into(),
            None => self.endpoint.as_str().into(),
        }
    }
}

fn request_endpoint<'a>(
    endpoint: &'a str,
    alternate_route: Option<SocketAddr>,
    relay_name: Option<&str>,
) -> Cow<'a, str> {
    let name = relay_name.unwrap_or(ROUTED_TLS_NAME);
    match alternate_route {
        Some(address) => format!("https://{name}:{}", address.port()).into(),
        None => endpoint.into(),
    }
}

fn route_client(
    builder: reqwest::ClientBuilder,
    alternate_route: Option<SocketAddr>,
    relay_name: Option<&str>,
) -> Result<Client> {
    let builder = match alternate_route {
        Some(address) => builder.resolve(relay_name.unwrap_or(ROUTED_TLS_NAME), address),
        None => builder,
    };
    Ok(builder.build()?)
}

pub fn now_unix() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

pub fn ensure_valid(connection: &Connection) -> Result<()> {
    if connection.version != 1 {
        bail!("Unsupported connection format");
    }
    if connection.expires_unix <= now_unix()? {
        bail!("Connection expired; obtain a new invitation from the Windows host");
    }
    let token = URL_SAFE_NO_PAD
        .decode(&connection.token)
        .context("Invalid connection token")?;
    if token.len() != 32 {
        bail!("Connection token must contain 32 random bytes");
    }
    let endpoint = Url::parse(&connection.endpoint).context("Invalid endpoint")?;
    if endpoint.scheme() != "https"
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || endpoint.path() != "/"
    {
        bail!("Endpoint must be an HTTPS origin without credentials, query, fragment or path");
    }
    match endpoint.host() {
        Some(Host::Ipv4(ip))
            if !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() => {}
        Some(Host::Ipv6(ip)) if !ip.is_unspecified() && !ip.is_multicast() => {}
        _ => bail!("Endpoint must identify a concrete IP address"),
    }
    if let Some(address) = connection.alternate_route {
        crate::pairing::validate_route(address)?;
    }
    if let Some(name) = &connection.relay_name {
        anyhow::ensure!(
            connection.alternate_route.is_some() && crate::pairing::valid_relay_name(name),
            "Invalid relay connection"
        );
    }
    if connection.certificate_pem.len() > 16 * 1024 {
        bail!("Certificate too large");
    }
    Certificate::from_pem(connection.certificate_pem.as_bytes())
        .context("Invalid server certificate")?;
    Ok(())
}

pub fn parse_invitation(invitation: &str) -> Result<Connection> {
    if invitation.len() > MAX_CONNECTION_BYTES as usize {
        bail!("Invitation too large");
    }
    let encoded = invitation
        .trim()
        .strip_prefix("wb1_")
        .context("Invitation must start with wb1_")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .context("Invalid invitation encoding")?;
    let connection: Connection =
        serde_json::from_slice(&bytes).context("Invalid invitation format")?;
    ensure_valid(&connection)?;
    Ok(connection)
}

pub fn load(path: &Path) -> Result<Connection> {
    let file = File::open(path).context("Cannot open connection file; run pair first")?;
    let mut bytes = Vec::new();
    file.take(MAX_CONNECTION_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONNECTION_BYTES {
        bail!("Connection file too large");
    }
    let connection: Connection =
        serde_json::from_slice(&bytes).context("Invalid connection file")?;
    ensure_valid(&connection)?;
    Ok(connection)
}

pub fn http_client(connection: &Connection) -> Result<Client> {
    ensure_valid(connection)?;
    let certificate = Certificate::from_pem(connection.certificate_pem.as_bytes())?;
    let builder = Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(certificate)
        .https_only(true)
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(130));
    route_client(
        builder,
        connection.alternate_route,
        connection.relay_name.as_deref(),
    )
}

/// Creates a new credential file. Existing credentials are never silently replaced.
pub fn save(path: &Path, connection: &Connection) -> Result<()> {
    ensure_valid(connection)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .context("Cannot create connection file (it may already exist)")?;
    // Restrict access BEFORE writing credentials.
    if let Err(error) = restrict_new_file(path) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    let result = (|| -> Result<()> {
        file.write_all(&serde_json::to_vec_pretty(connection)?)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    result
}

#[cfg(windows)]
fn restrict_new_file(path: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    let root = std::env::var_os("SystemRoot").context("SystemRoot is missing")?;
    let system32 = std::path::PathBuf::from(root).join("System32");
    let output = Command::new(system32.join("WindowsPowerShell/v1.0/powershell.exe"))
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
        ])
        .creation_flags(0x08000000)
        .output()
        .context("Cannot determine credential file owner")?;
    if !output.status.success() {
        bail!("Cannot determine credential file owner");
    }
    let sid = String::from_utf8(output.stdout)?;
    let sid = sid.trim();
    if !sid.starts_with("S-1-")
        || !sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
    {
        bail!("Invalid Windows owner SID");
    }
    let result = Command::new(system32.join("icacls.exe"))
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("*{sid}:(F)")])
        .creation_flags(0x08000000)
        .output()
        .context("Cannot restrict credential file permissions")?;
    if !result.status.success() {
        bail!("Cannot restrict credential file permissions");
    }
    Ok(())
}

#[cfg(not(windows))]
fn restrict_new_file(_path: &Path) -> Result<()> {
    Ok(())
}

/// Replace credentials atomically with a newly created private file in the same directory.
pub fn replace(path: &Path, connection: &Connection) -> Result<()> {
    use rand::Rng;
    ensure_valid(connection)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".winremote-{:032x}.tmp",
        rand::thread_rng().gen::<u128>()
    ));
    save(&temporary, connection)?;
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).context("Cannot atomically replace connection credentials");
    }
    Ok(())
}

/// Resolve a short invitation by authenticating a fresh TLS identity before accepting credentials.
/// Legacy certificate-bearing invitations remain supported.
pub async fn resolve_invitation(invitation: &str) -> Result<Connection> {
    if invitation.trim().starts_with("wb1_") {
        return parse_invitation(invitation);
    }
    if invitation.len() > 512 {
        bail!("Invitation too large");
    }
    let routes = crate::pairing::parse_invite_routes(invitation)?;
    let primary = resolve_route(&routes.endpoint, None, None, &routes.code).await;
    match (primary, routes.alternate) {
        (Ok(connection), _) => Ok(connection),
        (Err(_), Some(address)) => {
            resolve_route(
                &routes.endpoint,
                Some(address),
                routes.relay_name.as_deref(),
                &routes.code,
            )
            .await
        }
        (Err(error), None) => Err(error),
    }
}

async fn resolve_route(
    endpoint: &str,
    alternate_route: Option<SocketAddr>,
    relay_name: Option<&str>,
    code: &str,
) -> Result<Connection> {
    use crate::pairing::{self, Challenge, ChallengeRequest, FinishRequest};
    let address = request_endpoint(endpoint, alternate_route, relay_name);
    // This client is used ONLY for a public, credential-free challenge. Its response
    // is untrusted until the invitation code authenticates the complete TLS identity.
    let bootstrap = Client::builder()
        .use_rustls_tls()
        .danger_accept_invalid_certs(true)
        .https_only(true)
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10));
    let bootstrap = route_client(bootstrap, alternate_route, relay_name)?;
    let client_nonce = pairing::new_nonce();
    let challenge: Challenge = bounded_json(
        bootstrap
            .post(format!("{address}/v1/pair/challenge"))
            .json(&ChallengeRequest {
                client_nonce: client_nonce.clone(),
            })
            .send()
            .await
            .context("Cannot reach the Windows bridge")?,
    )
    .await?;
    if challenge.endpoint != endpoint || challenge.expires_unix <= now_unix()? {
        bail!("Pairing endpoint mismatch or invitation expired");
    }
    pairing::verify_server(code, &client_nonce, &challenge)
        .context("Wrong pairing code or untrusted host")?;
    // Temporary validated identity uses a placeholder token; no credential is sent
    // until the pinned TLS connection proves possession of the authenticated key.
    let identity = Connection {
        version: 1,
        endpoint: endpoint.to_owned(),
        alternate_route,
        relay_name: relay_name.map(str::to_owned),
        token: URL_SAFE_NO_PAD.encode([0u8; 32]),
        certificate_pem: challenge.certificate_pem.clone(),
        expires_unix: challenge.expires_unix,
    };
    let client = http_client(&identity)?;
    let proof = pairing::client_proof(code, &client_nonce, &challenge)?;
    let mut connection: Connection = bounded_json(
        client
            .post(format!("{}/v1/pair/finish", identity.request_endpoint()))
            .json(&FinishRequest {
                client_nonce,
                server_nonce: challenge.server_nonce,
                proof,
            })
            .send()
            .await
            .context("Pinned pairing connection failed")?,
    )
    .await?;
    ensure_valid(&connection)?;
    if connection.endpoint != identity.endpoint
        || connection.alternate_route.is_some()
        || connection.relay_name.is_some()
        || connection.certificate_pem != identity.certificate_pem
        || connection.expires_unix != identity.expires_unix
    {
        bail!("Pairing identity changed");
    }
    connection.alternate_route = alternate_route;
    connection.relay_name = identity.relay_name;
    Ok(connection)
}

async fn bounded_json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T> {
    if !response.status().is_success() {
        bail!("Pairing rejected (HTTP {})", response.status().as_u16());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > MAX_CONNECTION_BYTES as usize {
            bail!("Pairing response too large");
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).context("Invalid pairing response")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn valid_connection() -> Connection {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        Connection {
            version: 1,
            endpoint: "https://127.0.0.1:8443".into(),
            alternate_route: None,
            relay_name: None,
            token: URL_SAFE_NO_PAD.encode([17u8; 32]),
            certificate_pem: cert.cert.pem(),
            expires_unix: now_unix().unwrap() + 3600,
        }
    }
    #[test]
    fn invitation_roundtrip() {
        let connection = valid_connection();
        let invitation = format!(
            "wb1_{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&connection).unwrap())
        );
        assert_eq!(
            parse_invitation(&invitation).unwrap().endpoint,
            connection.endpoint
        );
    }
    #[test]
    fn rejects_expired_and_short_token() {
        let mut connection = valid_connection();
        connection.expires_unix = 0;
        assert!(ensure_valid(&connection).is_err());
        connection.expires_unix = now_unix().unwrap() + 3600;
        connection.token = URL_SAFE_NO_PAD.encode([0u8; 4]);
        assert!(ensure_valid(&connection).is_err());
    }
    #[test]
    fn rejects_unsafe_endpoints() {
        let mut connection = valid_connection();
        for endpoint in [
            "http://127.0.0.1",
            "https://user:pass@127.0.0.1",
            "https://127.0.0.1/x",
            "https://127.0.0.1/?token=secret",
            "https://127.0.0.1/#fragment",
            "https://0.0.0.0",
            "https://example.com",
        ] {
            connection.endpoint = endpoint.into();
            assert!(ensure_valid(&connection).is_err(), "{endpoint}");
        }
    }
    #[test]
    fn does_not_overwrite_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connection.json");
        let connection = valid_connection();
        save(&path, &connection).unwrap();
        assert_eq!(load(&path).unwrap().token, connection.token);
        assert!(save(&path, &connection).is_err());
    }

    #[test]
    fn atomic_replacement_preserves_old_credentials_on_invalid_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connection.json");
        let mut first = valid_connection();
        save(&path, &first).unwrap();
        let original_token = first.token.clone();
        first.expires_unix = 0;
        assert!(replace(&path, &first).is_err());
        assert_eq!(load(&path).unwrap().token, original_token);
        let mut second = valid_connection();
        second.token = URL_SAFE_NO_PAD.encode([19u8; 32]);
        replace(&path, &second).unwrap();
        assert_eq!(load(&path).unwrap().token, second.token);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

/// Atomically export a credential-bearing file, applying privacy before writing.
pub fn save_private_file(path: &Path, bytes: &[u8], overwrite: bool) -> Result<()> {
    if !path.is_absolute() {
        bail!("Export path must be absolute");
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                bail!("Export destination must not be a reparse point");
            }
        }
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("Export destination must be a regular file");
        }
        if !overwrite {
            bail!("Export destination already exists");
        }
    }
    let parent = path.parent().context("Export directory unavailable")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    restrict_new_file(file.path())?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    if overwrite {
        file.persist(path)
            .map_err(|_| anyhow::anyhow!("Cannot save private export"))?;
    } else {
        file.persist_noclobber(path)
            .map_err(|_| anyhow::anyhow!("Cannot save private export"))?;
    }
    Ok(())
}

#[cfg(test)]
mod private_export_tests {
    use super::*;

    #[test]
    fn private_exports_do_not_clobber_without_consent_and_replace_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invitation.png");
        save_private_file(&path, b"first", false).unwrap();
        assert!(save_private_file(&path, b"second", false).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        save_private_file(&path, b"second", true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(save_private_file(dir.path(), b"invalid", true).is_err());
    }
}
