//! Validate holder-supplied email rule metadata without changing the grant row.
use crate::permissions_fleet::lower_hex;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::{collections::HashSet, sync::Mutex};

pub(super) const FEATURE: &str = "email-scope";
pub(super) const REPLIES_FEATURE: &str = "email-scope-replies";
pub(super) const MEMBER: &str = "email_scope";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailScope {
    method: Method,
    #[serde(default, deserialize_with = "present_string")]
    connection_id: Option<String>,
    computer: String,
    account: Account,
    from: Vec<String>,
    recipients: Recipients,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Method {
    Gmail,
    AppleMail,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    address: String,
    #[serde(default, deserialize_with = "present_string")]
    credential_id: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    account_id: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    mail_account_id: Option<String>,
}

// Optional IDs may be omitted, but an explicit null is not an ID.
fn present_string<'de, D: Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    String::deserialize(de).map(Some)
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Recipients {
    Exact { value: String },
    Domain { value: String },
    Anyone {},
    Replies {},
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Cause {
    Shape,
    ConnectionId,
    Computer,
    AccountAddress,
    AccountIds,
    FromCount,
    FromAddress,
    FromDuplicate,
    FromMissingAccount,
    DenyReplies,
    RecipientAddress,
    RecipientDomain,
}

fn address(value: &str) -> bool {
    (3..=254).contains(&value.len())
        && value.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn domain(value: &str) -> bool {
    (1..=253).contains(&value.len())
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        })
}

fn account_id(value: &str) -> bool {
    (1..=256).contains(&value.len()) && !value.chars().any(char::is_control)
}

fn validate(value: &Value) -> Result<(), Cause> {
    let scope = serde_json::from_value::<EmailScope>(value.clone()).map_err(|_| Cause::Shape)?;
    let valid_connection = match scope.method {
        Method::Gmail => scope.connection_id.as_deref().is_some_and(account_id),
        Method::AppleMail => scope.connection_id.is_none(),
    };
    if !valid_connection {
        return Err(Cause::ConnectionId);
    }
    if !lower_hex(&scope.computer, 32) {
        return Err(Cause::Computer);
    }
    let account = &scope.account;
    if !address(&account.address) {
        return Err(Cause::AccountAddress);
    }
    let credential = account.credential_id.as_deref();
    let gmail = account.account_id.as_deref();
    let mail = account.mail_account_id.as_deref();
    let valid_ids = match scope.method {
        Method::Gmail => {
            credential.is_some_and(account_id) && gmail.is_some_and(account_id) && mail.is_none()
        }
        Method::AppleMail => {
            mail.is_some_and(account_id) && credential.is_none() && gmail.is_none()
        }
    };
    if !valid_ids {
        return Err(Cause::AccountIds);
    }
    let replies = matches!(&scope.recipients, Recipients::Replies {});
    let valid_from_count = if replies {
        scope.from.len() == 1
    } else {
        (1..=64).contains(&scope.from.len())
    };
    if !valid_from_count {
        return Err(Cause::FromCount);
    }
    let mut from = HashSet::with_capacity(scope.from.len());
    for sender in &scope.from {
        if !address(sender) {
            return Err(Cause::FromAddress);
        }
        if !from.insert(sender) {
            return Err(Cause::FromDuplicate);
        }
    }
    if !replies && !from.contains(&account.address) {
        return Err(Cause::FromMissingAccount);
    }
    match scope.recipients {
        Recipients::Exact { value } if !address(&value) => Err(Cause::RecipientAddress),
        Recipients::Domain { value } if !domain(&value) => Err(Cause::RecipientDomain),
        _ => Ok(()),
    }
}

#[derive(Default)]
pub(super) struct Warnings(Mutex<HashSet<(String, Cause)>>);

impl Warnings {
    pub(super) fn sanitize(&self, module: &str, row: &mut Value) {
        let Some(fields) = row.as_object_mut() else {
            return;
        };
        let deny_replies = fields.get("effect").and_then(Value::as_str) == Some("deny")
            && fields
                .get(MEMBER)
                .and_then(|scope| scope.get("recipients"))
                .and_then(|recipients| recipients.get("kind"))
                .and_then(Value::as_str)
                == Some("replies");
        let cause = if deny_replies {
            Some(Cause::DenyReplies)
        } else {
            fields.get(MEMBER).and_then(|scope| validate(scope).err())
        };
        if let Some(cause) = cause {
            fields.remove(MEMBER);
            let first = self
                .0
                .lock()
                .expect("email scope warnings lock")
                .insert((module.to_owned(), cause));
            if first {
                tracing::warn!(module, ?cause, "dropping malformed provider email scope");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn gmail() -> Value {
        json!({
            "method":"gmail","computer":"0123456789abcdef0123456789abcdef",
            "connection_id":"connection-1",
            "account":{"address":"Sender@example.test","credential_id":"cred","account_id":"acct"},
            "from":["Alias@example.test","Sender@example.test"],
            "recipients":{"kind":"exact","value":"Reader@example.test"}
        })
    }

    fn mail() -> Value {
        json!({
            "method":"apple_mail","computer":"0123456789abcdef0123456789abcdef",
            "account":{"address":"Sender@example.test","mail_account_id":"acct"},
            "from":["Sender@example.test"],"recipients":{"kind":"anyone"}
        })
    }

    fn change(base: &Value, object: &str, member: &str, value: Option<Value>, cause: Cause) {
        let mut scope = base.clone();
        let fields = scope.pointer_mut(object).unwrap().as_object_mut().unwrap();
        match value {
            Some(value) => {
                fields.insert(member.into(), value);
            }
            None => {
                fields.remove(member).expect("member to remove");
            }
        }
        assert_eq!(validate(&scope), Err(cause), "{object}/{member}: {scope}");
    }

    fn replies(mut scope: Value) -> Value {
        scope["from"] = json!(["billing@example.test"]);
        scope["recipients"] = json!({"kind":"replies"});
        scope
    }

    #[test]
    fn email_scope_objects_are_closed_and_require_their_typed_members() {
        let gmail = gmail();
        assert_eq!(validate(&gmail), Ok(()));
        assert_eq!(validate(&mail()), Ok(()));
        for invalid in [Value::Null, json!([]), json!("scope"), json!(1)] {
            assert_eq!(validate(&invalid), Err(Cause::Shape));
        }
        for object in ["", "/account", "/recipients"] {
            change(&gmail, object, "extra", Some(json!(1)), Cause::Shape);
        }
        for key in ["method", "computer", "account", "from", "recipients"] {
            for value in [None, Some(Value::Null), Some(json!(false))] {
                change(&gmail, "", key, value, Cause::Shape);
            }
        }
        change(&gmail, "", "method", Some(json!("smtp")), Cause::Shape);
        change(&gmail, "/account", "address", None, Cause::Shape);
        change(&gmail, "/account", "address", Some(json!(7)), Cause::Shape);
        change(&gmail, "", "from", Some(json!([null])), Cause::Shape);
        for computer in ["abcdef", "A".repeat(32).as_str(), "g".repeat(32).as_str()] {
            change(
                &gmail,
                "",
                "computer",
                Some(json!(computer)),
                Cause::Computer,
            );
        }
    }

    #[test]
    fn connection_id_is_required_for_gmail_and_forbidden_for_apple_mail() {
        let gmail = gmail();
        change(&gmail, "", "connection_id", None, Cause::ConnectionId);
        for id in [
            "".into(),
            "x".repeat(257),
            "é".repeat(129),
            "a\u{85}b".into(),
        ] {
            change(
                &gmail,
                "",
                "connection_id",
                Some(json!(id)),
                Cause::ConnectionId,
            );
        }
        for id in ["x".to_owned(), "é".repeat(128)] {
            let mut scope = gmail.clone();
            scope["connection_id"] = json!(id);
            assert_eq!(validate(&scope), Ok(()));
        }
        for value in [Value::Null, json!(42)] {
            change(
                &gmail,
                "",
                "connection_id",
                Some(value.clone()),
                Cause::Shape,
            );
            change(&mail(), "", "connection_id", Some(value), Cause::Shape);
        }
        change(
            &mail(),
            "",
            "connection_id",
            Some(json!("id")),
            Cause::ConnectionId,
        );
    }

    #[test]
    fn email_account_ids_are_method_specific_and_bounded() {
        let gmail = gmail();
        let mail = mail();
        for (base, required, forbidden) in [
            (
                &gmail,
                &["credential_id", "account_id"][..],
                &["mail_account_id"][..],
            ),
            (
                &mail,
                &["mail_account_id"][..],
                &["credential_id", "account_id"][..],
            ),
        ] {
            for &key in required {
                change(base, "/account", key, None, Cause::AccountIds);
                for id in [
                    "".into(),
                    "x".repeat(257),
                    "é".repeat(129),
                    "foo\u{85}bar".into(),
                ] {
                    change(base, "/account", key, Some(json!(id)), Cause::AccountIds);
                }
                let mut valid = base.clone();
                valid["account"][key] = json!("é".repeat(128));
                assert_eq!(validate(&valid), Ok(()), "256-byte {key}");
                change(base, "/account", key, Some(json!(1)), Cause::Shape);
            }
            for &key in forbidden {
                change(base, "/account", key, Some(json!("id")), Cause::AccountIds);
            }
            for &key in required.iter().chain(forbidden) {
                change(base, "/account", key, Some(Value::Null), Cause::Shape);
            }
        }
    }

    #[test]
    fn email_addresses_are_exact_and_bounded_by_bytes() {
        for good in [
            "A@b".into(),
            "o'brien@example.com".into(),
            format!("{}@b", "é".repeat(126)),
        ] {
            assert!(address(&good), "{good:?}");
        }
        for bad in [
            "ab".into(),
            "@ab".into(),
            "ab@".into(),
            "a@b@c".into(),
            "a@".into(),
            "a @b".into(),
            "a@b\u{a0}".into(),
            "a@b\u{1}".into(),
            format!("{}a@b", "é".repeat(126)),
        ] {
            assert!(!address(&bad), "{bad:?}");
        }
        let gmail = gmail();
        change(
            &gmail,
            "/account",
            "address",
            Some(json!("wrong")),
            Cause::AccountAddress,
        );
        change(
            &gmail,
            "/recipients",
            "value",
            Some(json!("wrong")),
            Cause::RecipientAddress,
        );
        change(
            &gmail,
            "",
            "from",
            Some(json!(["wrong"])),
            Cause::FromAddress,
        );
    }

    #[test]
    fn email_from_addresses_are_distinct_and_include_the_exact_account() {
        let mut scope = gmail();
        change(&scope, "", "from", Some(json!([])), Cause::FromCount);
        change(
            &scope,
            "",
            "from",
            Some(json!(["Sender@example.test", "Sender@example.test"])),
            Cause::FromDuplicate,
        );
        change(
            &scope,
            "",
            "from",
            Some(json!(["sender@example.test"])),
            Cause::FromMissingAccount,
        );
        let mut senders = vec!["sender@example.test".into(), "Sender@example.test".into()];
        senders.extend((2..64).map(|i| format!("Alias{i}@example.test")));
        scope["from"] = json!(senders);
        assert_eq!(validate(&scope), Ok(()), "64 case-sensitive addresses");
        senders.push("alias65@example.test".into());
        change(&scope, "", "from", Some(json!(senders)), Cause::FromCount);
    }

    #[test]
    fn reply_rules_take_one_address_and_forbid_a_recipient_value() {
        for base in [gmail(), mail()] {
            let scope = replies(base);
            assert_ne!(scope["from"][0], scope["account"]["address"]);
            assert_eq!(validate(&scope), Ok(()));
            for from in [
                json!([]),
                json!(["billing@example.test", "accounts@example.test"]),
            ] {
                change(&scope, "", "from", Some(from), Cause::FromCount);
            }
            for value in [Value::Null, json!("billing@example.test")] {
                change(&scope, "/recipients", "value", Some(value), Cause::Shape);
            }
            let mut account_address = scope.clone();
            account_address["from"] = json!([scope["account"]["address"].clone()]);
            assert_eq!(validate(&account_address), Ok(()));
        }
    }

    #[test]
    fn email_recipients_require_the_value_for_their_kind() {
        let exact = gmail();
        let mut domain_rule = gmail();
        domain_rule["recipients"] = json!({"kind":"domain","value":"example.test"});
        assert_eq!(validate(&domain_rule), Ok(()));
        for scope in [&exact, &domain_rule] {
            for value in [None, Some(Value::Null), Some(json!(["a@b"]))] {
                change(scope, "/recipients", "value", value, Cause::Shape);
            }
        }
        for value in [Value::Null, json!(""), json!("a@b")] {
            change(&mail(), "/recipients", "value", Some(value), Cause::Shape);
        }
        change(
            &mail(),
            "/recipients",
            "extra",
            Some(Value::Null),
            Cause::Shape,
        );
        change(&exact, "/recipients", "kind", None, Cause::Shape);
        change(
            &exact,
            "/recipients",
            "kind",
            Some(json!("contacts")),
            Cause::Shape,
        );
        change(
            &domain_rule,
            "/recipients",
            "value",
            Some(json!("EXAMPLE.test")),
            Cause::RecipientDomain,
        );
    }

    #[test]
    fn recipient_domain_labels_and_total_length_are_bounded() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        for valid in ["a", "a-b.123.test", &longest] {
            assert!(domain(valid), "{valid:?}");
        }
        for invalid in [
            "",
            ".a",
            "a.",
            "a..b",
            "a.-b",
            "a-.b",
            "É.test",
            "ab_cd",
            "ab cd",
            "A.test",
            &format!("a{label}"),
            &format!("{longest}c"),
        ] {
            assert!(!domain(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn malformed_scopes_log_once_per_holder_and_cause_without_values() {
        use std::{io::Write, sync::Arc};

        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let warnings = Warnings::default();
        let mut bad_computer = gmail();
        bad_computer["computer"] = json!("private computer value");
        let mut bad_from = gmail();
        bad_from["from"] = json!(["private alias value"]);
        let mut bad_connection = gmail();
        bad_connection["connection_id"] = json!("");
        let mut missing_connection = gmail();
        missing_connection
            .as_object_mut()
            .unwrap()
            .remove("connection_id");
        let unchanged = json!({"id":"rule-1","scope_label":"Send email"});
        let mut good = unchanged.clone();
        good[MEMBER] = gmail();
        let original = good.clone();
        warnings.sanitize("plexus", &mut good);
        assert_eq!(good, original);

        for (holder, scope) in [
            ("plexus", &bad_computer),
            ("plexus", &bad_computer),
            ("plexus", &bad_from),
            ("cerebellum", &bad_computer),
            ("plexus", &bad_connection),
            ("plexus", &missing_connection),
            ("cerebellum", &bad_connection),
        ] {
            let mut row = unchanged.clone();
            row[MEMBER] = scope.clone();
            warnings.sanitize(holder, &mut row);
            assert_eq!(row, unchanged);
        }
        let mut denial = unchanged.clone();
        denial["effect"] = json!("deny");
        denial[MEMBER] = replies(gmail());
        let mut without_scope = denial.clone();
        without_scope.as_object_mut().unwrap().remove(MEMBER);
        for _ in 0..2 {
            let mut row = denial.clone();
            warnings.sanitize("plexus", &mut row);
            assert_eq!(row, without_scope, "the denial itself remains listed");
        }

        let output = log.0.lock().unwrap();
        let text = std::str::from_utf8(&output).unwrap();
        assert_eq!(text.lines().count(), 6, "{text}");
        for expected in [
            "module=\"plexus\" cause=Computer",
            "module=\"plexus\" cause=FromAddress",
            "module=\"cerebellum\" cause=Computer",
            "module=\"plexus\" cause=ConnectionId",
            "module=\"cerebellum\" cause=ConnectionId",
            "module=\"plexus\" cause=DenyReplies",
        ] {
            assert_eq!(text.matches(expected).count(), 1, "{text}");
        }
        assert!(!text.contains("private"), "{text}");
        assert!(!text.contains("example.test"), "{text}");
    }
}
