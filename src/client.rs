//! What `rw` does to a pool's manifest and prints for a client: a client added or removed, and the
//! config a client imports, as text or a QR code.

use crate::crd::{Client, RoadwarriorPool};
use anyhow::{Context, Result, anyhow, bail};
use k8s_openapi::api::core::v1::Secret;
use sliplib_config::Obfuscation;
use sliplib_mesh::addressing;
use sliplib_secrets::wireguard::PrivateKey;
use std::net::IpAddr;

/// A client's private key: known when `rw` just generated it or was given it, unknown otherwise.
#[derive(Debug)]
pub enum ClientPrivateKey {
    Known(PrivateKey),
    Unknown,
}

/// What a client config takes from the pool's Secret.
#[derive(Debug, PartialEq)]
pub struct Identity {
    pub public_key: String,
    pub obfuscation: Obfuscation,
}

/// The pool's public key and obfuscation, from its Secret.
pub fn identity(secret: &Secret) -> Result<Identity> {
    let name = secret.metadata.name.as_deref().unwrap_or_default();
    let private_key = value(secret, "privateKey")?
        .with_context(|| format!("Secret {name:?} has no privateKey"))?;
    let public_key = PrivateKey::from(private_key)
        .public_key()
        .with_context(|| format!("Secret {name:?}: privateKey"))?;
    let obfuscation: Obfuscation = match value(secret, "obfuscation")? {
        Some(text) => sliplib_yaml::from_str(&text)
            .with_context(|| format!("Secret {name:?}: obfuscation"))?,
        None => Obfuscation::default(),
    };
    obfuscation
        .validate()
        .with_context(|| format!("Secret {name:?}: obfuscation"))?;
    Ok(Identity {
        public_key,
        obfuscation,
    })
}

/// `key` of `stringData`, else of `data`: the API server writes `stringData` over `data`.
fn value(secret: &Secret, key: &str) -> Result<Option<String>> {
    if let Some(text) = secret.string_data.as_ref().and_then(|data| data.get(key)) {
        return Ok(Some(text.clone()));
    }
    secret
        .data
        .as_ref()
        .and_then(|data| data.get(key))
        .map(|bytes| {
            String::from_utf8(bytes.0.clone()).with_context(|| format!("{key} is not UTF-8"))
        })
        .transpose()
}

/// A client to add: `allowed_ips` as `--allowed-ips` gives them, comma-separated.
pub struct NewClient<'a> {
    pub name: &'a str,
    pub allowed_ips: &'a str,
    pub groups: Vec<String>,
    pub public_key: Option<&'a str>,
}

/// Adds the client to the pool, and returns the config of a key generated for it. The pool is left
/// as it was when the client is refused: by a key the pool holds, or by a rule of the CRD.
pub fn add(
    pool: &mut RoadwarriorPool,
    new: NewClient,
    secret: Option<&Secret>,
    chosen: Option<&str>,
) -> Result<Option<String>> {
    let (private_key, public_key) = match (new.public_key, secret) {
        (Some(public_key), _) => (ClientPrivateKey::Unknown, public_key.to_owned()),
        (None, Some(_)) => {
            let private_key = PrivateKey::generate();
            let public_key = private_key.public_key()?;
            (ClientPrivateKey::Known(private_key), public_key)
        }
        (None, None) => bail!(
            "a key generated now would never be seen: give --secret to print its config, or \
             --public-key"
        ),
    };
    let client = Client {
        public_key,
        name: new.name.to_owned(),
        allowed_ips: new
            .allowed_ips
            .split(',')
            .map(parse_allowed_ip)
            .collect::<Result<_>>()?,
        groups: new.groups,
    };
    let pool_name = pool_name(pool);
    if let Some(holder) = pool
        .spec
        .clients
        .iter()
        .find(|held| held.public_key == client.public_key)
    {
        bail!(
            "pool {pool_name:?}: client {:?} holds publicKey {}",
            holder.name,
            client.public_key
        );
    }
    let mut edited = pool.clone();
    edited.spec.clients.push(client.clone());
    edited
        .validate_cel()
        .map_err(|refused| anyhow!("pool {pool_name:?}: {refused}"))?;
    let text = match (&private_key, secret) {
        (ClientPrivateKey::Known(_), Some(secret)) => Some(client_config(
            &edited,
            secret,
            &client,
            &private_key,
            chosen,
        )?),
        _ => None,
    };
    *pool = edited;
    Ok(text)
}

/// Removes client `name` from the pool.
pub fn remove(pool: &mut RoadwarriorPool, name: &str) -> Result<Client> {
    let index = position(pool, name)?;
    Ok(pool.spec.clients.remove(index))
}

/// The config of client `name`, its private key a placeholder unless given.
pub fn config(
    pool: &RoadwarriorPool,
    secret: &Secret,
    name: &str,
    private_key: Option<&PrivateKey>,
    chosen: Option<&str>,
) -> Result<String> {
    pool.validate_cel()
        .map_err(|refused| anyhow!("pool {:?}: {refused}", pool_name(pool)))?;
    let client = &pool.spec.clients[position(pool, name)?];
    let private_key = match private_key {
        Some(given) => {
            anyhow::ensure!(
                given.public_key().context("--private-key-file")? == client.public_key,
                "--private-key-file does not match the publicKey of client {name:?}"
            );
            ClientPrivateKey::Known(given.clone())
        }
        None => ClientPrivateKey::Unknown,
    };
    client_config(pool, secret, client, &private_key, chosen)
}

fn position(pool: &RoadwarriorPool, name: &str) -> Result<usize> {
    pool.spec
        .clients
        .iter()
        .position(|client| client.name == name)
        .with_context(|| {
            let names: Vec<&str> = pool.spec.clients.iter().map(|c| c.name.as_str()).collect();
            format!(
                "pool {:?} has no client {name:?}; its clients are {}",
                pool_name(pool),
                names.join(", ")
            )
        })
}

fn pool_name(pool: &RoadwarriorPool) -> &str {
    pool.metadata.name.as_deref().unwrap_or_default()
}

fn client_config(
    pool: &RoadwarriorPool,
    secret: &Secret,
    client: &Client,
    private_key: &ClientPrivateKey,
    chosen: Option<&str>,
) -> Result<String> {
    let secret_name = secret.metadata.name.as_deref().unwrap_or_default();
    anyhow::ensure!(
        secret_name == pool.spec.secret_name,
        "the Secret given is {secret_name:?}, and pool {:?} holds its key in {:?}: give that one",
        pool_name(pool),
        pool.spec.secret_name
    );
    let identity = identity(secret)?;
    Ok(render_client_config(
        private_key,
        &client.allowed_ips,
        pool.spec.dns.as_ref().map(|dns| dns.join(", ")).as_deref(),
        &identity.public_key,
        &endpoint(pool, chosen),
        &identity.obfuscation,
    ))
}

/// `invert` swaps dark and light modules. A dark terminal shows a dark module in its light text
/// colour, the opposite of a printed code; the WireGuard app's scanner refuses that polarity, while
/// AmneziaWG's and a plain camera read either.
pub fn render_qr(config_text: &str, invert: bool) -> Result<String> {
    let code = qrcode::QrCode::new(config_text).context("the config does not fit a QR code")?;
    let mut renderer = code.render::<qrcode::render::unicode::Dense1x2>();
    if invert {
        renderer
            .dark_color(qrcode::render::unicode::Dense1x2::Light)
            .light_color(qrcode::render::unicode::Dense1x2::Dark);
    }
    Ok(renderer.build())
}

/// A bare address is a host: `/32` or `/128`.
fn parse_allowed_ip(input: &str) -> Result<String> {
    let input = input.trim();
    if input.contains('/') {
        let net =
            sliplib_net::parse(input).with_context(|| format!("--allowed-ips entry {input:?}"))?;
        return Ok(net.to_string());
    }
    let address: IpAddr = input
        .parse()
        .with_context(|| format!("--allowed-ips entry {input:?} is not an address"))?;
    let prefix = if address.is_ipv4() { 32 } else { 128 };
    Ok(format!("{address}/{prefix}"))
}

/// The pool's `endpoint`, or the one chosen, at the pool's port unless it carries its own.
fn endpoint(pool: &RoadwarriorPool, chosen: Option<&str>) -> String {
    addressing::endpoint(chosen.unwrap_or(&pool.spec.endpoint), pool.spec.port)
}

/// The WireGuard `.conf` shape, which AmneziaWG apps read with extra keys; those come only from a
/// pool with obfuscation. `S1`..`S4`, `H1`..`H4`, the header protection key and the trailer switch
/// are what both ends share. `Jc`, `Jmin` and `Jmax` are the sending end's alone, and go to the
/// client because it initiates. The tuning values, the decoys and the cookie switch stay with the
/// pool. No leading comment: no importer reads one.
fn render_client_config(
    private_key: &ClientPrivateKey,
    address: &[String],
    dns: Option<&str>,
    server_public_key: &str,
    endpoint: &str,
    obfuscation: &Obfuscation,
) -> String {
    let mut out = String::new();
    out.push_str("[Interface]\n");
    let key_line = match private_key {
        ClientPrivateKey::Known(k) => k.expose(),
        ClientPrivateKey::Unknown => "<enter your private key here>",
    };
    out.push_str(&format!("PrivateKey = {key_line}\n"));
    out.push_str(&format!("Address = {}\n", address.join(", ")));
    if let Some(dns) = dns {
        out.push_str(&format!("DNS = {dns}\n"));
    }

    if obfuscation != &Obfuscation::default() {
        macro_rules! field {
            ($label:literal, $f:ident) => {
                if let Some(v) = obfuscation.$f {
                    out.push_str(&format!(concat!($label, " = {}\n"), v));
                }
            };
        }
        field!("Jc", jc);
        field!("Jmin", jmin);
        field!("Jmax", jmax);
        field!("S1", s1);
        field!("S2", s2);
        field!("S3", s3);
        field!("S4", s4);
        field!("H1", h1);
        field!("H2", h2);
        field!("H3", h3);
        field!("H4", h4);
        if let Some(key) = &obfuscation.header_protection_key {
            out.push_str(&format!("HeaderProtectionKey = {}\n", key.expose()));
        }
        if obfuscation.random_trailers == Some(true) {
            out.push_str("RandomTrailers = on\n");
        }
    }

    out.push('\n');
    out.push_str("[Peer]\n");
    out.push_str(&format!("PublicKey = {server_public_key}\n"));
    out.push_str(&format!("Endpoint = {endpoint}\n"));
    out.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");
    // A client sits behind NAT, whose mapping times out without traffic, and the pool cannot
    // reach it until it sends again. 25 s is WireGuard's own suggestion.
    out.push_str("PersistentKeepalive = 25\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sliplib_config::Range;

    fn pool() -> RoadwarriorPool {
        sliplib_yaml::from_str(include_str!("../docs/example/pool.yaml")).unwrap()
    }

    fn secret() -> Secret {
        sliplib_yaml::from_str(include_str!("../docs/example/secret.yaml")).unwrap()
    }

    fn secret_of(private_key: &PrivateKey, obfuscation: Option<&str>) -> Secret {
        let mut secret = secret();
        let data = secret.string_data.as_mut().unwrap();
        data.insert("privateKey".to_owned(), private_key.expose().to_owned());
        match obfuscation {
            Some(obfuscation) => data.insert("obfuscation".to_owned(), obfuscation.to_owned()),
            None => data.remove("obfuscation"),
        };
        secret
    }

    fn says(error: &anyhow::Error, parts: &[&str]) {
        let error = format!("{error:#}");
        for part in parts {
            assert!(error.contains(part), "{part:?} not in {error}");
        }
    }

    #[test]
    fn the_identity_is_the_public_half_of_the_key_and_the_obfuscation_read_as_yaml() {
        let key = PrivateKey::generate();
        let read = identity(&secret_of(&key, Some("jc: 4\nh1: 5-9\n"))).unwrap();
        assert_eq!(read.public_key, key.public_key().unwrap());
        assert_eq!(
            read.obfuscation,
            Obfuscation {
                jc: Some(4),
                h1: Some(Range::new(5, 9).unwrap()),
                ..Obfuscation::default()
            }
        );
        assert_eq!(
            identity(&secret_of(&key, None)).unwrap().obfuscation,
            Obfuscation::default()
        );
        assert_eq!(identity(&secret()).unwrap().obfuscation.s2, Some(18));
    }

    // As the API server stores a Secret applied with `stringData`, and how a manifest may carry it.
    #[test]
    fn the_identity_reads_data_where_string_data_leaves_a_key_out() {
        let key = PrivateKey::generate();
        let mut secret = secret_of(&key, None);
        let data = secret.string_data.take().unwrap();
        secret.data = Some(
            data.into_iter()
                .map(|(name, value)| (name, k8s_openapi::ByteString(value.into_bytes())))
                .collect(),
        );
        assert_eq!(
            identity(&secret).unwrap().public_key,
            key.public_key().unwrap()
        );

        let over = PrivateKey::generate();
        secret.string_data = Some([("privateKey".to_owned(), over.expose().to_owned())].into());
        assert_eq!(
            identity(&secret).unwrap().public_key,
            over.public_key().unwrap()
        );
    }

    #[test]
    fn a_secret_without_a_key_or_with_an_obfuscation_the_module_refuses_gives_no_identity() {
        let mut keyless = secret();
        keyless.string_data.as_mut().unwrap().remove("privateKey");
        says(&identity(&keyless).unwrap_err(), &["north", "privateKey"]);

        let key = PrivateKey::generate();
        let refused = format!("header_protection_key: {}\n", key.expose());
        says(
            &identity(&secret_of(&key, Some(&refused))).unwrap_err(),
            &["north", "obfuscation", "s3, s4"],
        );
    }

    fn new_client<'a>(name: &'a str, public_key: Option<&'a str>) -> NewClient<'a> {
        NewClient {
            name,
            allowed_ips: "203.0.113.29, 2001:db8::29/128",
            groups: vec!["all".to_owned()],
            public_key,
        }
    }

    const KEY_C: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=";

    #[test]
    fn a_client_added_with_its_public_key_joins_the_pool_and_gets_no_config() {
        let mut pool = pool();
        let added = add(&mut pool, new_client("tablet", Some(KEY_C)), None, None).unwrap();
        assert!(added.is_none());
        assert_eq!(
            pool.spec.clients.last().unwrap(),
            &Client {
                public_key: KEY_C.to_owned(),
                name: "tablet".to_owned(),
                allowed_ips: vec!["203.0.113.29/32".to_owned(), "2001:db8::29/128".to_owned()],
                groups: vec!["all".to_owned()],
            }
        );
    }

    #[test]
    fn a_client_added_without_a_public_key_gets_a_key_whose_config_is_printed() {
        let mut pool = pool();
        let text = add(&mut pool, new_client("tablet", None), Some(&secret()), None)
            .unwrap()
            .unwrap();
        let private_key = text
            .lines()
            .find_map(|line| line.strip_prefix("PrivateKey = "))
            .unwrap();
        assert_eq!(
            PrivateKey::from(private_key).public_key().unwrap(),
            pool.spec.clients.last().unwrap().public_key
        );
        assert!(
            text.contains("Address = 203.0.113.29/32, 2001:db8::29/128\n"),
            "{text}"
        );
    }

    // For `add`, the printed config is the only copy of the key it generates.
    #[test]
    fn the_secret_of_another_pool_is_refused_naming_both() {
        let mut south = secret();
        south.metadata.name = Some("south".to_owned());
        let mut pool = pool();
        says(
            &add(&mut pool, new_client("tablet", None), Some(&south), None).unwrap_err(),
            &["south", "north"],
        );
        assert_eq!(pool, self::pool());
        says(
            &config(&pool, &south, "phone", None, None).unwrap_err(),
            &["south", "north"],
        );
    }

    #[test]
    fn a_key_nobody_would_see_is_not_generated() {
        let mut pool = pool();
        says(
            &add(&mut pool, new_client("tablet", None), None, None).unwrap_err(),
            &["--secret", "--public-key"],
        );
        assert_eq!(pool, self::pool());
    }

    #[test]
    fn a_client_is_refused_by_a_taken_name_or_key_or_any_rule_of_the_crd() {
        let taken_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        for (new, refusal) in [
            (new_client("tablet", Some(taken_key)), "publicKey"),
            (new_client("laptop", Some(KEY_C)), "name"),
            (
                NewClient {
                    allowed_ips: "203.0.113.29/28",
                    ..new_client("tablet", Some(KEY_C))
                },
                "allowedIPs",
            ),
            (
                NewClient {
                    groups: vec![],
                    ..new_client("tablet", Some(KEY_C))
                },
                "groups",
            ),
        ] {
            let mut pool = pool();
            says(&add(&mut pool, new, None, None).unwrap_err(), &[refusal]);
            assert_eq!(pool, self::pool());
        }
    }

    #[test]
    fn allowed_ips_take_a_host_prefix_only_where_none_is_given() {
        for (given, parsed) in [
            ("203.0.113.29", "203.0.113.29/32"),
            ("2001:db8::1", "2001:db8::1/128"),
            ("203.0.113.0/28", "203.0.113.0/28"),
            (" 2001:db8::/120", "2001:db8::/120"),
        ] {
            assert_eq!(parse_allowed_ip(given).unwrap(), parsed);
        }
        assert!(parse_allowed_ip("not-an-ip").is_err());
        assert!(parse_allowed_ip("203.0.113.29/99").is_err());
    }

    #[test]
    fn a_client_is_removed_by_name_and_a_missing_one_names_the_clients() {
        let mut pool = pool();
        assert_eq!(remove(&mut pool, "laptop").unwrap().name, "laptop");
        let names = pool.spec.clients.iter().map(|client| client.name.as_str());
        assert_eq!(names.collect::<Vec<_>>(), ["phone"]);
        says(
            &remove(&mut pool, "laptop").unwrap_err(),
            &["laptop", "phone"],
        );
    }

    #[test]
    fn a_config_takes_a_private_key_only_when_it_matches_the_client() {
        let key = PrivateKey::generate();
        let mut pool = pool();
        pool.spec.clients[0].public_key = key.public_key().unwrap();
        let config_with =
            |given: Option<&PrivateKey>| config(&pool, &secret(), "laptop", given, None);

        let text = config_with(None).unwrap();
        assert!(
            text.contains("PrivateKey = <enter your private key here>\n"),
            "{text}"
        );
        let text = config_with(Some(&key)).unwrap();
        assert!(
            text.contains(&format!("PrivateKey = {}\n", key.expose())),
            "{text}"
        );
        says(
            &config_with(Some(&PrivateKey::generate())).unwrap_err(),
            &["laptop", "does not match"],
        );
        says(
            &config(&pool, &secret(), "tablet", None, None).unwrap_err(),
            &["tablet", "laptop, phone"],
        );
    }

    // A manifest `rw` is pointed at need not have been applied.
    #[test]
    fn a_config_is_refused_for_a_pool_the_crd_refuses() {
        let mut pool = pool();
        pool.spec.clients[1].allowed_ips = vec!["203.0.113.6/28".to_owned()];
        says(
            &config(&pool, &secret(), "phone", None, None).unwrap_err(),
            &["north", "allowedIPs"],
        );
    }

    #[test]
    fn a_config_dials_the_pools_endpoint_at_its_port_unless_another_is_chosen() {
        let pool = pool();
        assert_eq!(endpoint(&pool, None), "node-a.example.com:51820");
        assert_eq!(
            endpoint(&pool, Some("rw.example.com")),
            "rw.example.com:51820"
        );
    }

    #[test]
    fn a_config_carries_the_pools_dns_and_identity() {
        let text = config(&pool(), &secret(), "phone", None, None).unwrap();
        let identity = identity(&secret()).unwrap();
        for line in [
            "DNS = 203.0.113.53\n".to_owned(),
            format!("PublicKey = {}\n", identity.public_key),
            "Endpoint = node-a.example.com:51820\n".to_owned(),
            "Jc = 4\n".to_owned(),
        ] {
            assert!(text.contains(&line), "{line:?} not in {text}");
        }
    }

    fn client_config_of(obfuscation: &Obfuscation) -> String {
        render_client_config(
            &ClientPrivateKey::Unknown,
            &["203.0.113.42/32".to_string()],
            None,
            "server-public-key",
            "192.0.2.10:51821",
            obfuscation,
        )
    }

    #[test]
    fn a_config_is_the_wireguard_shape_with_every_line_a_client_reads() {
        let key = ClientPrivateKey::Known("client-private-key".into());
        let addresses = ["203.0.113.42/32".to_owned(), "2001:db8::42/128".to_owned()];
        assert_eq!(
            render_client_config(
                &key,
                &addresses,
                Some("203.0.113.53"),
                "server-public-key",
                "192.0.2.10:51821",
                &Obfuscation {
                    jc: Some(4),
                    h4: Some(2_070_706_730.into()),
                    ..Obfuscation::default()
                },
            ),
            "[Interface]\n\
             PrivateKey = client-private-key\n\
             Address = 203.0.113.42/32, 2001:db8::42/128\n\
             DNS = 203.0.113.53\n\
             Jc = 4\n\
             H4 = 2070706730\n\
             \n\
             [Peer]\n\
             PublicKey = server-public-key\n\
             Endpoint = 192.0.2.10:51821\n\
             AllowedIPs = 0.0.0.0/0, ::/0\n\
             PersistentKeepalive = 25\n"
        );
    }

    // The notation a client's config reads: one number, or `lo-hi`.
    #[test]
    fn a_config_writes_a_header_range_as_the_client_reads_it() {
        let cfg = client_config_of(&Obfuscation {
            h1: Some(Range::new(5, 9).unwrap()),
            h2: Some(10.into()),
            ..Obfuscation::default()
        });
        assert!(cfg.contains("H1 = 5-9\n"), "{cfg}");
        assert!(cfg.contains("H2 = 10\n"), "{cfg}");
    }

    // What a client lacks of these it cannot talk to the pool with: without the key or the
    // trailer switch no handshake completes, without S3 no cookie reply is read, without S4 no
    // data packet.
    #[test]
    fn a_config_carries_what_both_ends_of_a_pool_must_share() {
        let key = PrivateKey::generate();
        let cfg = client_config_of(&Obfuscation {
            s1: Some(15),
            s2: Some(16),
            s3: Some(60),
            s4: Some(20),
            header_protection_key: Some(key.expose().into()),
            random_trailers: Some(true),
            ..Obfuscation::default()
        });
        let interface = cfg.split("[Peer]").next().unwrap();
        for line in [
            "S3 = 60\n".to_string(),
            "S4 = 20\n".to_string(),
            format!("HeaderProtectionKey = {}\n", key.expose()),
            "RandomTrailers = on\n".to_string(),
        ] {
            assert!(interface.contains(&line), "{line:?} not in {cfg}");
        }
    }

    #[test]
    fn a_config_leaves_out_what_the_pool_does_not_set() {
        let cfg = client_config_of(&Obfuscation {
            s1: Some(15),
            random_trailers: Some(false),
            ..Obfuscation::default()
        });
        for absent in ["S3", "S4", "HeaderProtectionKey", "RandomTrailers"] {
            assert!(!cfg.contains(absent), "{absent}: {cfg}");
        }
        let plain = client_config_of(&Obfuscation::default());
        assert!(!plain.contains("Jc"), "{plain}");
    }

    #[test]
    fn an_inverted_qr_swaps_dark_and_light() {
        let normal = render_qr("[Interface]\nPrivateKey = x\n", false).unwrap();
        let inverted = render_qr("[Interface]\nPrivateKey = x\n", true).unwrap();
        assert_ne!(normal, inverted);
        assert_eq!(normal.lines().count(), inverted.lines().count());
    }
}
