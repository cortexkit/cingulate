//! One statement of each version that the crate reads. Every name, id and key is
//! invented.

#![allow(dead_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;

/// The pairing and the approval key of an invented phone.
pub const PAIRING: &str = "11111111111111111111111111111111";
pub const APPROVAL_KEY: &str = "abababababababababababababababababababababababababababababababab";
/// Ten minutes before the secret statements end.
pub const NOW: u64 = 1_700_000_000_000;

pub const AGENT_V1: &str = r#"{"agent_id":"agent-A","coverage":"scope","durations":["once","hour","session","permanent"],"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","scope":{"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"H"},"secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"use":{"host":"x.test","location":"header:X-Api-Key","path_prefix":"/repos/a"},"v":"ck-secret-use-statement/v1"}"#;
pub const AGENT_V2: &str = r#"{"agent_id":"agent-A","asking_member_id":"fed-computer:11111111111111111111111111111111","coverage":"scope","durations":["once","hour","session","permanent"],"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","scope":{"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"H"},"secret":{"incarnation":"00000000000000000000000000000149","kind":"site_login","name":"login"},"use":{"origin":"https://x.test"},"v":"ck-secret-use-statement/v2"}"#;
pub const AGENT_V3: &str = r#"{"agent_id":"agent-A","asking_member_id":"fed-computer:11111111111111111111111111111111","coverage":"scope","durations":["once","hour","session","permanent"],"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","scope":{"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"H"},"secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"use":{"location":"header:X-Api-Key","rules":[{"host":"*.y.test","path_prefix":""},{"host":"x.test","path_prefix":"/repos/a"}]},"v":"ck-secret-use-statement/v3"}"#;
pub const AGENT_V4: &str = r#"{"agent_id":"agent-A","coverage":"scope","durations":["once","session"],"member_id":"fed-computer:22222222222222222222222222222222","mode":"fleet","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000001","scope":{"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"H"},"secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"use":{"host":"x.test","location":"header:X-Api-Key","path_prefix":"/repos/a"},"v":"ck-secret-use-statement/v4"}"#;
pub const LOGIN_V4: &str = r#"{"agent_id":"agent-A","coverage":"scope","durations":["once","session"],"member_id":"fed-computer:22222222222222222222222222222222","mode":"fleet","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000002","scope":{"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"H"},"secret":{"incarnation":"00000000000000000000000000000149","kind":"site_login","name":"login"},"sign_in":true,"use":{"origin":"https://x.test"},"v":"ck-secret-use-statement/v4"}"#;
pub const LOCAL_V1: &str = r#"{"agent_id":"agent-A","command":"ssh server","coverage":"scope","durations":["once","hour","session"],"key":{"credential_id":"signing:agent:ssh","fingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","incarnation":"00000000000000000000000000000149"},"member_id":"fed-computer:22222222222222222222222222222222","program":"ssh","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000005","scope":{"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"H"},"target":{"host":"x.test","port":22,"user":"alice"},"use":"ssh_sign","v":"ck-secret-local-use-statement/v1","workdir":"/home/alice"}"#;
pub const LOCAL_V2: &str = r#"{"agent_id":"agent-A","command":"apt upgrade","coverage":"scope","durations":["once"],"expects":"password prompt","member_id":"fed-computer:22222222222222222222222222222222","mode":"fleet","program":"sudo","purpose":"update packages","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000005","scope":{"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"H"},"secret":{"incarnation":"00000000000000000000000000000149","kind":"local_program","name":"sudo"},"target":{"user":"root"},"undoable":"no","use":"sudo_password","v":"ck-secret-local-use-statement/v2","workdir":"/home/alice"}"#;
pub const FLOW_V1: &str = r#"{"durations":["version"],"flow":{"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","install_id":"install-A","version":7},"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000011","secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"use":{"host":"x.test","location":"header:X-Api-Key","methods":["GET","POST"],"path_prefix":"/repos/a"},"v":"ck-secret-flow-statement/v1"}"#;
pub const FLOW_V2: &str = r#"{"asking_member_id":"fed-computer:11111111111111111111111111111111","durations":["version"],"flow":{"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","install_id":"install-A","version":7},"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000011","secret":{"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":"key"},"use":{"host":"x.test","location":"header:X-Api-Key","methods":["GET","POST"],"path_prefix":"/repos/a"},"v":"ck-secret-flow-statement/v2"}"#;
pub const FLOW_V3: &str = r#"{"durations":["version"],"flow":{"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","install_id":"install-A","version":7},"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000011","secret":{"incarnation":"00000000000000000000000000000149","kind":"site_login","name":"login"},"use":{"origins":["https://a.test","https://b.test"]},"v":"ck-secret-flow-statement/v3"}"#;
pub const CREDENTIAL_V1: &str = r#"{"credential":{"id":"github","incarnation":"00000000000000000000000000000149","name":"github-key"},"durations":["version"],"flow":{"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","install_id":"install-A","version":7},"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000012","use":{"host":"x.test","location":"header:X-Api-Key","methods":["GET","POST"],"path_prefix":"/repos/a"},"v":"ck-secret-flow-credential-statement/v1"}"#;
pub const CREDENTIAL_V2: &str = r#"{"credential":{"id":"github","incarnation":"00000000000000000000000000000149","name":"github-key"},"durations":["version"],"flow":{"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","install_id":"install-A","version":7},"member_id":"fed-computer:22222222222222222222222222222222","mode":"fleet","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000012","use":{"host":"x.test","location":"header:X-Api-Key","methods":["GET","POST"],"path_prefix":"/repos/a"},"v":"ck-secret-flow-credential-statement/v2"}"#;
pub const CONNECT_V1: &str = r#"{"connect":{"connect_ref":"mail-1","name":"work-mail","provider":"example-mail"},"durations":["version"],"flow":{"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","install_id":"install-A","version":7},"member_id":"fed-computer:22222222222222222222222222222222","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000013","use":{"host":"x.test","location":"header:X-Api-Key","methods":["GET","POST"],"path_prefix":"/repos/a"},"v":"ck-secret-flow-connect-statement/v1"}"#;
pub const CONNECT_V2: &str = r#"{"connect":{"connect_ref":"mail-1","name":"work-mail","provider":"example-mail"},"durations":["version"],"flow":{"code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","flow_id":"daily-fetch","install_id":"install-A","version":7},"member_id":"fed-computer:22222222222222222222222222222222","mode":"fleet","request_expires_at_ms":1700000600000,"request_id":"01HF7YAT000000000000000013","use":{"host":"x.test","location":"header:X-Api-Key","methods":["GET","POST"],"path_prefix":"/repos/a"},"v":"ck-secret-flow-connect-statement/v2"}"#;
pub const ACCESS_V1: &str = r#"{"computer":"fed-computer:22222222222222222222222222222222","display_name":"Garden","expires_at_ms":1700003600000,"final_name":"garden","grants":[{"operation":"read","selector":"embedding-provider","selector_kind":"category"},{"operation":"list","selector":"signing:garden","selector_kind":"exact"}],"issued_at_ms":1700000000000,"kind":"enroll","op_sha256":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","principal":"enrolled:garden","proposed_name":"garden-app","request_id":"abababababababababababababababababababababababababababababababab","v":"ck-vault-access-statement/v1"}"#;

pub const ALL: [(&str, &str); 15] = [
    ("AGENT_V1", AGENT_V1),
    ("AGENT_V2", AGENT_V2),
    ("AGENT_V3", AGENT_V3),
    ("AGENT_V4", AGENT_V4),
    ("LOGIN_V4", LOGIN_V4),
    ("LOCAL_V1", LOCAL_V1),
    ("LOCAL_V2", LOCAL_V2),
    ("FLOW_V1", FLOW_V1),
    ("FLOW_V2", FLOW_V2),
    ("FLOW_V3", FLOW_V3),
    ("CREDENTIAL_V1", CREDENTIAL_V1),
    ("CREDENTIAL_V2", CREDENTIAL_V2),
    ("CONNECT_V1", CONNECT_V1),
    ("CONNECT_V2", CONNECT_V2),
    ("ACCESS_V1", ACCESS_V1),
];

pub fn value(statement: &str) -> Value {
    serde_json::from_str(statement).unwrap()
}

pub fn canonical(value: &Value) -> Vec<u8> {
    serde_jcs::to_vec(value).unwrap()
}

/// The statement after `change`, as a card carries it.
pub fn changed(statement: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value = value(statement);
    change(&mut value);
    encode(&canonical(&value))
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn request_id(encoded: &str) -> String {
    let bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    value["request_id"].as_str().unwrap().to_owned()
}
