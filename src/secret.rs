//! A pool's Secret: `awg.private_key`, and one `awg.obfuscation.<field>` per field of sliplib's
//! `Obfuscation` the pool sets. A pool of plain WireGuard holds the key alone.

use crate::crd::RoadwarriorPool;
use anyhow::{Context, Result, bail};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use sliplib_config::Obfuscation;
use sliplib_secrets::wireguard::{PrivateKey, decode_key};
use sliplib_yaml::{Mapping, Value};
use std::collections::BTreeMap;

pub const NAMESPACE: &str = "slipmesh";
pub const PRIVATE_KEY: &str = "awg.private_key";
pub const OBFUSCATION: &str = "awg.obfuscation.";
/// The one secret among the obfuscation fields: like the private key, it is generated, since a key
/// given on the command line stays in shell history and the process list.
const HEADER_PROTECTION_KEY: &str = "awg.obfuscation.header_protection_key";

/// What a pool's Secret holds.
#[derive(Debug, PartialEq)]
pub struct PoolSecret {
    pub private_key: PrivateKey,
    pub obfuscation: Obfuscation,
}

/// Refuses a Secret that is not the one `pool` names.
pub fn of(pool: &RoadwarriorPool, secret: &Secret) -> Result<()> {
    let name = secret.metadata.name.as_deref().unwrap_or_default();
    anyhow::ensure!(
        name == pool.spec.secret_name,
        "the Secret given is {name:?}, and pool {:?} holds its key in {:?}: give that one",
        pool.metadata.name.as_deref().unwrap_or_default(),
        pool.spec.secret_name
    );
    Ok(())
}

/// The pool's key and obfuscation, the latter checked as the module would.
pub fn read(secret: &Secret) -> Result<PoolSecret> {
    let name = secret.metadata.name.as_deref().unwrap_or_default();
    let entries = entries(secret)?;
    let private_key = entries
        .get(PRIVATE_KEY)
        .map(|key| PrivateKey::from(key.as_str()))
        .with_context(|| format!("Secret {name:?} has no {PRIVATE_KEY}"))?;
    private_key
        .public_key()
        .with_context(|| format!("Secret {name:?}: {PRIVATE_KEY}"))?;
    let mut fields = Mapping::new();
    for (key, value) in &entries {
        if key == PRIVATE_KEY {
            continue;
        }
        let Some(field) = key.strip_prefix(OBFUSCATION) else {
            bail!("Secret {name:?}: {key} is neither {PRIVATE_KEY} nor {OBFUSCATION}<field>");
        };
        // A string as its YAML scalar, for the field's own type to take.
        let value: Value =
            sliplib_yaml::from_str(value).with_context(|| format!("Secret {name:?}: {key}"))?;
        // Read as unset, it would hide a value lost on the way.
        if value.is_null() {
            bail!("Secret {name:?}: {key} is empty: give it a value, or remove the key");
        }
        let one = Mapping::from_iter([(Value::String(field.to_owned()), value.clone())]);
        sliplib_yaml::strict::<Obfuscation, _>(Value::Mapping(one))
            .with_context(|| format!("Secret {name:?}: {key}"))?;
        fields.insert(Value::String(field.to_owned()), value);
    }
    let obfuscation: Obfuscation = sliplib_yaml::strict(Value::Mapping(fields))
        .with_context(|| format!("Secret {name:?}: its obfuscation"))?;
    obfuscation
        .validate()
        .with_context(|| format!("Secret {name:?}: its obfuscation"))?;
    if let Some(key) = &obfuscation.header_protection_key {
        decode_key(key.expose())
            .with_context(|| format!("Secret {name:?}: {OBFUSCATION}header_protection_key"))?;
    }
    Ok(PoolSecret {
        private_key,
        obfuscation,
    })
}

/// Every key of `stringData`, and of `data` where `stringData` leaves it out, as the API server
/// writes `stringData` over `data`.
fn entries(secret: &Secret) -> Result<BTreeMap<String, String>> {
    let mut entries = BTreeMap::new();
    for (key, bytes) in secret.data.iter().flatten() {
        let text =
            String::from_utf8(bytes.0.clone()).with_context(|| format!("{key} is not UTF-8"))?;
        entries.insert(key.clone(), text);
    }
    for (key, text) in secret.string_data.iter().flatten() {
        entries.insert(key.clone(), text.clone());
    }
    Ok(entries)
}

/// A Secret named `name`, with a key and an obfuscation generated for it.
pub fn obfuscated(name: &str) -> Result<Secret> {
    let mut obfuscation = Obfuscation::default();
    sliplib_mesh::mint::obfuscation(&mut obfuscation)
        .with_context(|| format!("Secret {name:?}: its obfuscation"))?;
    let mut secret = plain(name);
    let data = secret.data.get_or_insert_default();
    let fields = sliplib_yaml::to_value(&obfuscation)?;
    for (field, value) in fields.as_mapping().into_iter().flatten() {
        // The plain YAML scalar, which `read` parses back.
        let text = sliplib_yaml::to_string(value)?.trim_end().to_owned();
        let field = field.as_str().unwrap_or_default();
        data.insert(
            format!("{OBFUSCATION}{field}"),
            ByteString(text.into_bytes()),
        );
    }
    read(&secret)?;
    Ok(secret)
}

/// A Secret named `name` for a pool of plain WireGuard, with a key generated for it.
pub fn plain(name: &str) -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(NAMESPACE.to_owned()),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".to_owned()),
        data: Some(data(BTreeMap::from([(
            PRIVATE_KEY.to_owned(),
            PrivateKey::generate().expose().to_owned(),
        )]))),
        ..Secret::default()
    }
}

/// Every key under `data`: with client-side apply, Argo CD's default, a key removed from the
/// write-only `stringData` stays in the stored `data`, so a removal would never reach the cluster.
fn data(entries: BTreeMap<String, String>) -> BTreeMap<String, ByteString> {
    entries
        .into_iter()
        .map(|(key, value)| (key, ByteString(value.into_bytes())))
        .collect()
}

/// `secret` with each `<key>=<value>` of `sets` applied, every other key kept, read back before it
/// is returned. `awg.private_key=new` generates a key; an empty value removes the key, which the
/// Secret must hold. Every key is written under `data`.
pub fn edit(secret: Secret, sets: &[String]) -> Result<Secret> {
    let mut entries = entries(&secret)?;
    for set in sets {
        let (key, value) = set
            .split_once('=')
            .with_context(|| format!("--set {set}: give it as <key>=<value>"))?;
        if key == PRIVATE_KEY || (key == HEADER_PROTECTION_KEY && !value.is_empty()) {
            anyhow::ensure!(
                value == "new",
                "--set {key} takes only `new`, which generates a key: one given on the command \
                 line stays in shell history and the process list"
            );
            // 32 random bytes in base64, which a header protection key is too.
            entries.insert(key.to_owned(), PrivateKey::generate().expose().to_owned());
        } else if key.starts_with(OBFUSCATION) {
            if value.is_empty() {
                let name = secret.metadata.name.as_deref().unwrap_or_default();
                entries
                    .remove(key)
                    .with_context(|| format!("--set {key}=: the Secret {name:?} holds no {key}"))?;
            } else {
                entries.insert(key.to_owned(), value.to_owned());
            }
        } else {
            bail!(
                "--set {key}: a pool's Secret holds {PRIVATE_KEY} and {OBFUSCATION}<field> alone"
            );
        }
    }
    let edited = Secret {
        data: Some(data(entries)),
        string_data: None,
        ..secret
    };
    read(&edited)?;
    Ok(edited)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sliplib_config::Range;

    fn example() -> Secret {
        sliplib_yaml::from_str(include_str!("../docs/example/secret.yaml")).unwrap()
    }

    fn holding(keys: &[(&str, &str)]) -> Secret {
        let mut secret = example();
        secret.string_data = Some(
            keys.iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        );
        secret
    }

    fn says(error: &anyhow::Error, parts: &[&str]) {
        let error = format!("{error:#}");
        for part in parts {
            assert!(error.contains(part), "{part:?} not in {error}");
        }
    }

    #[test]
    fn each_obfuscation_key_is_read_as_the_field_it_names() {
        let key = PrivateKey::generate();
        let read = read(&holding(&[
            (PRIVATE_KEY, key.expose()),
            ("awg.obfuscation.jc", "4"),
            ("awg.obfuscation.h1", "5-9"),
            ("awg.obfuscation.random_trailers", "true"),
        ]))
        .unwrap();
        assert_eq!(read.private_key, key);
        assert_eq!(
            read.obfuscation,
            Obfuscation {
                jc: Some(4),
                h1: Some(Range::new(5, 9).unwrap()),
                random_trailers: Some(true),
                ..Obfuscation::default()
            }
        );
        assert_eq!(super::read(&example()).unwrap().obfuscation.s2, Some(18));
    }

    #[test]
    fn a_secret_with_the_key_alone_is_plain_wireguard() {
        let key = PrivateKey::generate();
        let read = read(&holding(&[(PRIVATE_KEY, key.expose())])).unwrap();
        assert_eq!(read.obfuscation, Obfuscation::default());
    }

    // As the API server stores a Secret applied with `stringData`, and how a manifest may carry it.
    #[test]
    fn data_is_read_where_string_data_leaves_a_key_out() {
        let key = PrivateKey::generate();
        let mut secret = holding(&[(PRIVATE_KEY, key.expose()), ("awg.obfuscation.jc", "4")]);
        let data = secret.string_data.take().unwrap();
        secret.data = Some(
            data.into_iter()
                .map(|(name, value)| (name, k8s_openapi::ByteString(value.into_bytes())))
                .collect(),
        );
        assert_eq!(read(&secret).unwrap().obfuscation.jc, Some(4));

        let over = PrivateKey::generate();
        secret.string_data = Some([(PRIVATE_KEY.to_owned(), over.expose().to_owned())].into());
        assert_eq!(read(&secret).unwrap().private_key, over);
    }

    #[test]
    fn a_secret_is_refused_for_a_key_it_lacks_one_it_should_not_hold_or_a_value_it_cannot_take() {
        let key = PrivateKey::generate();
        let refused = key.expose().to_owned();
        for (keys, named) in [
            (
                vec![("awg.obfuscation.jc", "4")],
                vec!["north", PRIVATE_KEY],
            ),
            (
                vec![
                    (PRIVATE_KEY, refused.as_str()),
                    ("awg.obfuscation.jc2", "4"),
                ],
                vec!["north", "jc2"],
            ),
            (
                vec![(PRIVATE_KEY, refused.as_str()), ("obfuscation.jc", "4")],
                vec!["north", "obfuscation.jc"],
            ),
            (
                vec![
                    (PRIVATE_KEY, refused.as_str()),
                    ("awg.obfuscation.jc", "four"),
                ],
                vec!["north", "awg.obfuscation.jc"],
            ),
            // Read as unset, it would hide a value lost on the way.
            (
                vec![(PRIVATE_KEY, refused.as_str()), ("awg.obfuscation.jc", "")],
                vec!["north", "awg.obfuscation.jc", "empty"],
            ),
            (
                vec![(PRIVATE_KEY, refused.as_str()), ("awg.obfuscation.jc", "~")],
                vec!["north", "awg.obfuscation.jc", "empty"],
            ),
            (
                vec![
                    (PRIVATE_KEY, refused.as_str()),
                    ("awg.obfuscation.jc", "null"),
                ],
                vec!["north", "awg.obfuscation.jc", "empty"],
            ),
            // The module takes it as 32 bytes, the same as a private key.
            (
                vec![
                    (PRIVATE_KEY, refused.as_str()),
                    ("awg.obfuscation.s1", "12"),
                    ("awg.obfuscation.s2", "13"),
                    ("awg.obfuscation.s3", "12"),
                    ("awg.obfuscation.s4", "12"),
                    ("awg.obfuscation.header_protection_key", "not-a-key"),
                ],
                vec!["north", "awg.obfuscation.header_protection_key"],
            ),
            // What the module refuses: a header protection key without the nonce in s3 and s4.
            (
                vec![
                    (PRIVATE_KEY, refused.as_str()),
                    ("awg.obfuscation.header_protection_key", refused.as_str()),
                ],
                vec!["north", "s3, s4"],
            ),
        ] {
            says(&read(&holding(&keys)).unwrap_err(), &named);
        }
    }

    #[test]
    fn a_new_secret_holds_every_obfuscation_field_the_module_has_ranges_for() {
        let secret = obfuscated("north").unwrap();
        assert_eq!(secret.metadata, plain("north").metadata);
        let held = read(&secret).unwrap();
        let o = &held.obfuscation;
        assert!(
            [o.jc, o.jmin, o.jmax, o.s1, o.s2]
                .iter()
                .all(Option::is_some)
                && [o.h1, o.h2, o.h3, o.h4].iter().all(Option::is_some),
            "{o:?}"
        );
    }

    #[test]
    fn a_plain_secret_is_named_for_the_pool_and_holds_a_new_key_alone() {
        let secret = plain("north");
        assert_eq!(secret.metadata.name.as_deref(), Some("north"));
        assert_eq!(secret.metadata.namespace.as_deref(), Some(NAMESPACE));
        assert_eq!(secret.type_.as_deref(), Some("Opaque"));
        let written = written(&secret);
        assert_eq!(written.keys().collect::<Vec<_>>(), [PRIVATE_KEY]);
        assert_eq!(read(&secret).unwrap().obfuscation, Obfuscation::default());
        assert_ne!(read(&plain("north")).unwrap(), read(&secret).unwrap());
    }

    fn string_data(secret: &Secret) -> &BTreeMap<String, String> {
        secret.string_data.as_ref().unwrap()
    }

    /// What `slipmesh-rw` writes: every key under `data`, none under `stringData`.
    fn written(secret: &Secret) -> BTreeMap<String, String> {
        assert!(secret.string_data.is_none(), "{secret:?}");
        let data = secret.data.as_ref().unwrap();
        data.iter()
            .map(|(key, value)| (key.clone(), String::from_utf8(value.0.clone()).unwrap()))
            .collect()
    }

    #[test]
    fn an_edit_sets_and_removes_fields_and_keeps_every_other_key() {
        let edited = edit(
            example(),
            &[
                "awg.obfuscation.h1=6000-6099".to_owned(),
                "awg.obfuscation.jc=".to_owned(),
            ],
        )
        .unwrap();
        let mut expected = string_data(&example()).clone();
        expected.insert("awg.obfuscation.h1".to_owned(), "6000-6099".to_owned());
        expected.remove("awg.obfuscation.jc");
        assert_eq!(written(&edited), expected);
        assert_eq!(edited.metadata, example().metadata);
    }

    #[test]
    fn an_edit_generates_a_new_key_and_takes_none_from_the_command_line() {
        let edited = edit(example(), &[format!("{PRIVATE_KEY}=new")]).unwrap();
        let old = read(&example()).unwrap();
        let new = read(&edited).unwrap();
        assert_ne!(new.private_key, old.private_key);
        assert_eq!(new.obfuscation, old.obfuscation);

        let given = PrivateKey::generate();
        says(
            &edit(example(), &[format!("{PRIVATE_KEY}={}", given.expose())]).unwrap_err(),
            &[PRIVATE_KEY, "new"],
        );
    }

    #[test]
    fn an_edit_generates_a_header_protection_key_and_takes_none_from_the_command_line() {
        let key = "awg.obfuscation.header_protection_key";
        // The module wants each of s1..s4 to hold the key's nonce.
        let nonces = [
            "awg.obfuscation.s3=12".to_owned(),
            "awg.obfuscation.s4=12".to_owned(),
        ];
        let with = |value: &str| {
            let mut sets = nonces.to_vec();
            sets.push(format!("{key}={value}"));
            edit(example(), &sets)
        };
        let generated = with("new").unwrap();
        let first = read(&generated).unwrap().obfuscation.header_protection_key;
        let second = read(&with("new").unwrap())
            .unwrap()
            .obfuscation
            .header_protection_key;
        assert!(first.is_some() && first != second, "{first:?}");
        assert!(!written(&edit(generated, &[format!("{key}=")]).unwrap()).contains_key(key));

        let given = PrivateKey::generate();
        says(&with(given.expose()).unwrap_err(), &[key, "new"]);
    }

    #[test]
    fn an_edit_is_refused_when_its_result_is() {
        for (set, named) in [
            ("awg.obfuscation.jc=four", "awg.obfuscation.jc"),
            ("awg.obfuscation.jc2=4", "jc2"),
            ("awg.port=51820", "awg.port"),
            ("awg.obfuscation.jc", "="),
            // A typo would otherwise remove nothing and succeed.
            ("awg.obfuscation.s3=", "holds no awg.obfuscation.s3"),
        ] {
            says(&edit(example(), &[set.to_owned()]).unwrap_err(), &[named]);
        }
    }

    // With client-side apply, Argo CD's default, a key removed from the write-only `stringData`
    // stays in the stored `data`: a removal reaches the cluster only through `data`.
    #[test]
    fn an_edit_writes_every_key_under_data() {
        let edited = edit(example(), &["awg.obfuscation.jc=5".to_owned()]).unwrap();
        let written = written(&edited);
        assert_eq!(written["awg.obfuscation.jc"], "5");
        assert_eq!(written.len(), string_data(&example()).len());
    }
}
