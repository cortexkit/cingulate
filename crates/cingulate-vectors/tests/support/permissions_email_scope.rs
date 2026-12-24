use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use ck_cingulate::{
    Handler, Options, PermissionsCallError, PermissionsCatalog, PermissionsRuntime,
};
use serde_json::{json, Value};

use super::served_permissions::{self as permissions, Provider, Runtime};

const TAG: &str = "permissions-email-scope-v1";
const LIST: &str = "permissions.list_all";
const REVOKE: &str = "permissions.revoke";
const GMAIL: &str = "plexus";
const MAIL: &str = "cerebellum";
const FIRST_MAIL_RULE: &str = "apple-mail-personal";
const SECOND_MAIL_RULE: &str = "apple-mail-work";
const COMPUTER: &str = "0123456789abcdef0123456789abcdef";

pub(super) fn opted_in() -> Value {
    json!({"clientFeatures":["email-scope"]})
}

pub(super) fn replies_opted_in() -> Value {
    json!({"clientFeatures":["email-scope","email-scope-replies"]})
}

fn row(module: &str, id: &str, scope: Value) -> Value {
    json!({
        "id":id,"agent_id":"agent-alf","holder":{"kind":"agent","agent_id":"agent-alf"},
        "module":module,"subject_label":"Send email","scope":"email_send",
        "scope_label":"Send email from this account","granted_at_ms":1000000,"email_scope":scope
    })
}

fn gmail_scope(recipients: Value) -> Value {
    json!({
        "method":"gmail","computer":COMPUTER,"connection_id":"connection-1",
        "account":{"address":"Example.Sender@example.test","credential_id":"cred-1","account_id":"gmail-1"},
        "from":["Alias@example.test","Example.Sender@example.test"],"recipients":recipients
    })
}

fn mail_scope(address: &str, account_id: &str) -> Value {
    json!({
        "method":"apple_mail","computer":COMPUTER,
        "account":{"address":address,"mail_account_id":account_id},
        "from":[address],"recipients":{"kind":"anyone"}
    })
}

fn exact() -> Value {
    json!({"kind":"exact","value":"Example.Reader@example.test"})
}

fn reply_scope(mut scope: Value, from: &str) -> Value {
    scope["from"] = json!([from]);
    scope["recipients"] = json!({"kind":"replies"});
    scope
}

fn reply_row(module: &str, id: &str, scope: Value, from: &str) -> Value {
    let mut row = row(module, id, reply_scope(scope, from));
    row["scope"] = json!("email_reply");
    row["subject_label"] = json!("Reply to email");
    row["scope_label"] = json!(format!("Reply from {from} without asking"));
    row
}

pub(super) fn reply_rows() -> BTreeMap<&'static str, Vec<Value>> {
    BTreeMap::from([
        (
            GMAIL,
            vec![reply_row(
                GMAIL,
                "gmail-replies",
                gmail_scope(exact()),
                "billing@example.test",
            )],
        ),
        (
            MAIL,
            vec![reply_row(
                MAIL,
                "mail-replies",
                mail_scope("mailbox@example.test", "mail-replies"),
                "billing@example.test",
            )],
        ),
    ])
}

fn malformed_reply_rows() -> BTreeMap<&'static str, Vec<Value>> {
    let gmail = reply_row(
        GMAIL,
        "gmail-replies",
        gmail_scope(exact()),
        "billing@example.test",
    );
    let mail = reply_row(
        MAIL,
        "mail-replies",
        mail_scope("mailbox@example.test", "mail-replies"),
        "billing@example.test",
    );
    let mut two_from = gmail.clone();
    two_from["id"] = json!("gmail-replies-two-from");
    two_from["email_scope"]["from"] = json!(["billing@example.test", "accounts@example.test"]);
    let mut no_from = mail.clone();
    no_from["id"] = json!("mail-replies-no-from");
    no_from["email_scope"]["from"] = json!([]);
    let mut with_value = gmail;
    with_value["id"] = json!("gmail-replies-with-value");
    with_value["email_scope"]["recipients"]["value"] = json!("billing@example.test");
    let mut denial = mail;
    denial["id"] = json!("mail-deny-replies");
    denial["effect"] = json!("deny");
    BTreeMap::from([
        (GMAIL, vec![two_from, with_value]),
        (MAIL, vec![no_from, denial]),
    ])
}

pub(super) fn standard_rows() -> BTreeMap<&'static str, Vec<Value>> {
    BTreeMap::from([
        (
            GMAIL,
            vec![
                row(GMAIL, "gmail-exact", gmail_scope(exact())),
                row(
                    GMAIL,
                    "gmail-exact-other-connection",
                    with_member(
                        &gmail_scope(exact()),
                        "",
                        "connection_id",
                        Some(json!("connection-2")),
                    ),
                ),
                row(
                    GMAIL,
                    "gmail-domain",
                    gmail_scope(json!({"kind":"domain","value":"example.test"})),
                ),
            ],
        ),
        (
            MAIL,
            vec![
                row(
                    MAIL,
                    FIRST_MAIL_RULE,
                    mail_scope("Personal@example.test", "mail-1"),
                ),
                row(
                    MAIL,
                    SECOND_MAIL_RULE,
                    mail_scope("Work@example.test", "mail-2"),
                ),
            ],
        ),
    ])
}

struct StandIns {
    catalog: Runtime,
    rows: Mutex<BTreeMap<&'static str, Vec<Value>>>,
}

#[async_trait]
impl PermissionsRuntime for StandIns {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.catalog.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        let mut rows = self.rows.lock().unwrap();
        let rows = rows.get_mut(module).expect("stand-in holder");
        match method {
            "permissions.list" => {
                assert_eq!(params, json!({}), "reader features stay at Cingulate");
                Ok(json!({"grants":rows}))
            }
            REVOKE => {
                assert_eq!(module, MAIL);
                assert_eq!(params, json!({"id":FIRST_MAIL_RULE}));
                let before = rows.len();
                rows.retain(|row| row["id"] != FIRST_MAIL_RULE);
                assert_eq!(rows.len(), before - 1);
                Ok(json!({"outcome":"revoked"}))
            }
            _ => panic!("unexpected call {module} {method}"),
        }
    }
}

pub(super) fn handler(rows: BTreeMap<&'static str, Vec<Value>>) -> Handler {
    let catalog = Runtime::new(
        rows.keys()
            .map(|module| Provider::new(module, json!([])))
            .collect(),
    );
    let handler = Handler::new(Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        sweep_timer: false,
        ..Default::default()
    });
    handler.set_permissions_runtime(Arc::new(StandIns {
        catalog,
        rows: Mutex::new(rows),
    }));
    handler
}

pub(super) async fn list(handler: &Handler, request: Value) -> Result<Value, Value> {
    permissions::call(handler, &permissions::phone(), LIST, request).await
}

fn vector(method: &str, request: Value, reply: Value) -> Value {
    let stamp = permissions::phone();
    json!({"tag":TAG,"method":method,"request":request,"reply":reply,
        "route":{"principal":stamp.principal,"operator_surface":stamp.operator_surface,"sim_surface":stamp.sim_surface}})
}

fn list_vector(request: Value, reply: Value, providers: BTreeMap<&str, Vec<Value>>) -> Value {
    let mut case = vector(LIST, request, reply);
    let replies: BTreeMap<_, _> = providers
        .into_iter()
        .map(|(module, rows)| (module, json!({"grants":rows})))
        .collect();
    case["provider_replies"] = json!(replies);
    case
}

fn malformed_rows() -> BTreeMap<&'static str, Vec<Value>> {
    let mut gmail = vec![row(GMAIL, "scope-not-object", Value::Null)];
    let base = gmail_scope(exact());
    for (id, object, key, value) in [
        ("unknown-scope-field", "", "extra", Some(json!(true))),
        ("missing-method", "", "method", None),
        ("unknown-method", "", "method", Some(json!("smtp"))),
        ("gmail-missing-connection-id", "", "connection_id", None),
        (
            "gmail-empty-connection-id",
            "",
            "connection_id",
            Some(json!("")),
        ),
        (
            "gmail-long-connection-id",
            "",
            "connection_id",
            Some(json!("x".repeat(257))),
        ),
        (
            "gmail-control-connection-id",
            "",
            "connection_id",
            Some(json!("connection\n1")),
        ),
        (
            "bad-computer",
            "",
            "computer",
            Some(json!(COMPUTER.to_uppercase())),
        ),
        ("account-not-object", "", "account", Some(json!("gmail-1"))),
        ("missing-address", "/account", "address", None),
        (
            "bad-address",
            "/account",
            "address",
            Some(json!("@example.test")),
        ),
        (
            "unknown-account-field",
            "/account",
            "extra",
            Some(json!(true)),
        ),
        (
            "gmail-missing-credential-id",
            "/account",
            "credential_id",
            None,
        ),
        ("gmail-missing-account-id", "/account", "account_id", None),
        (
            "gmail-null-id",
            "/account",
            "credential_id",
            Some(Value::Null),
        ),
        (
            "gmail-bad-id",
            "/account",
            "account_id",
            Some(json!("gmail\n1")),
        ),
        (
            "gmail-forbids-mail-id",
            "/account",
            "mail_account_id",
            Some(json!("mail-1")),
        ),
        (
            "from-not-array",
            "",
            "from",
            Some(json!("sender@example.test")),
        ),
        ("from-empty", "", "from", Some(json!([]))),
        (
            "from-too-many",
            "",
            "from",
            Some(json!((0..65)
                .map(|i| format!("alias{i}@example.test"))
                .collect::<Vec<_>>())),
        ),
        (
            "from-invalid-address",
            "",
            "from",
            Some(json!([base["account"]["address"], "invalid address"])),
        ),
        (
            "from-duplicate",
            "",
            "from",
            Some(json!([
                base["account"]["address"],
                base["account"]["address"]
            ])),
        ),
        (
            "from-missing-account",
            "",
            "from",
            Some(json!(["example.sender@example.test"])),
        ),
        (
            "recipients-not-object",
            "",
            "recipients",
            Some(json!(["exact"])),
        ),
        (
            "unknown-recipient-field",
            "/recipients",
            "extra",
            Some(json!(true)),
        ),
        ("missing-recipient-kind", "/recipients", "kind", None),
        (
            "unknown-recipient-kind",
            "/recipients",
            "kind",
            Some(json!("contacts")),
        ),
        ("exact-missing-value", "/recipients", "value", None),
        (
            "exact-bad-value",
            "/recipients",
            "value",
            Some(json!("two@@example.test")),
        ),
        (
            "domain-missing-value",
            "",
            "recipients",
            Some(json!({"kind":"domain"})),
        ),
        (
            "domain-bad-value",
            "",
            "recipients",
            Some(json!({"kind":"domain","value":"EXAMPLE.test"})),
        ),
    ] {
        gmail.push(row(GMAIL, id, with_member(&base, object, key, value)));
    }
    let base = mail_scope("Personal@example.test", "mail-1");
    let mail = [
        ("mail-missing-id", "/account", "mail_account_id", None),
        (
            "mail-forbids-connection-id",
            "",
            "connection_id",
            Some(json!("connection-1")),
        ),
        (
            "mail-forbids-account-id",
            "/account",
            "account_id",
            Some(json!("gmail-1")),
        ),
        (
            "mail-forbids-credential-id",
            "/account",
            "credential_id",
            Some(json!("cred-1")),
        ),
        (
            "anyone-forbids-value",
            "/recipients",
            "value",
            Some(Value::Null),
        ),
    ]
    .map(|(id, object, key, value)| row(MAIL, id, with_member(&base, object, key, value)))
    .into();
    BTreeMap::from([(GMAIL, gmail), (MAIL, mail)])
}

fn with_member(base: &Value, object: &str, key: &str, value: Option<Value>) -> Value {
    let mut scope = base.clone();
    let fields = scope.pointer_mut(object).unwrap().as_object_mut().unwrap();
    match value {
        Some(value) => fields.insert(key.into(), value),
        None => fields.remove(key),
    };
    scope
}

pub async fn served_cases() -> Vec<(&'static str, Value)> {
    let provider_rows = standard_rows();
    let main = handler(provider_rows.clone());
    let new_reply = list(&main, opted_in()).await.unwrap();
    let old_reply = list(&main, json!({})).await.unwrap();

    let revoke_request = json!({"module":MAIL,"id":FIRST_MAIL_RULE});
    let revoke_reply = permissions::confirmed_phone_revoke(&main, revoke_request.clone())
        .await
        .unwrap();
    let mut revoke = vector(REVOKE, revoke_request, revoke_reply);
    revoke["operator_confirm"] = json!("confirmed");
    let after_reply = list(&main, opted_in()).await.unwrap();
    let mut remaining = provider_rows.clone();
    remaining
        .get_mut(MAIL)
        .unwrap()
        .retain(|row| row["id"] != FIRST_MAIL_RULE);

    let bad_rows = malformed_rows();
    let bad_reply = list(&handler(bad_rows.clone()), opted_in()).await.unwrap();
    let reply_rows = reply_rows();
    let reply_handler = handler(reply_rows.clone());
    let reply_new = list(&reply_handler, replies_opted_in()).await.unwrap();
    let reply_email_only = list(&reply_handler, opted_in()).await.unwrap();
    let reply_old = list(&reply_handler, json!({})).await.unwrap();
    let bad_reply_rows = malformed_reply_rows();
    let bad_replies = list(&handler(bad_reply_rows.clone()), replies_opted_in())
        .await
        .unwrap();
    vec![
        (
            "served-list-new-reader",
            list_vector(opted_in(), new_reply, provider_rows.clone()),
        ),
        (
            "served-list-old-reader",
            list_vector(json!({}), old_reply, provider_rows),
        ),
        ("served-revoke-one-mail-account", revoke),
        (
            "served-list-after-revoke",
            list_vector(opted_in(), after_reply, remaining),
        ),
        (
            "served-list-malformed",
            list_vector(opted_in(), bad_reply, bad_rows),
        ),
        (
            "served-list-replies-reader",
            list_vector(replies_opted_in(), reply_new, reply_rows.clone()),
        ),
        (
            "served-list-replies-email-scope-reader",
            list_vector(opted_in(), reply_email_only, reply_rows.clone()),
        ),
        (
            "served-list-replies-old-reader",
            list_vector(json!({}), reply_old, reply_rows),
        ),
        (
            "served-list-replies-malformed",
            list_vector(replies_opted_in(), bad_replies, bad_reply_rows),
        ),
    ]
}
