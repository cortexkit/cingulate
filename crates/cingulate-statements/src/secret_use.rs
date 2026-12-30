//! Statements that a Fonso's request writes: a saved secret for a web service,
//! or a password or signature for a program on one computer.

use std::collections::HashSet;

use cingulate_grant::secret_use::StatementRule;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    common::{
        asking_computer, asking_fits, computer, members, present, ulid, Coverage, Destination,
        Duration, Scope, Secret, WrittenUse,
    },
    program_run,
    statement::{Read, Version},
    Body, ProgramRun, StatementError,
};

/// A Fonso, or one of its workers, asks to use a saved secret
/// (`ck-secret-use-statement/v1` to `v4`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AgentSecret {
    /// The number after `/v`: 2 is a request forwarded from another computer, 3
    /// carries several hosts or origins, 4 is a fleet statement.
    pub version: u8,
    pub request_id: String,
    /// The computer whose vault serves the request.
    pub member_id: String,
    /// The paired computer the Fonso asked from; `None` when it asked on the
    /// vault's own computer, and always `None` in version 4.
    pub asking_member_id: Option<String>,
    pub scope: Scope,
    /// The Fonso's id; `None` when the vault knows none for the asking scope.
    pub agent_id: Option<String>,
    pub coverage: Coverage,
    pub secret: Secret,
    pub destination: Destination,
    /// Whether the Fonso may also press the sign-in button, without asking a
    /// second time. **Say it on the card**, or let the person only decline. Only a
    /// fleet statement for a `site_login` can have it.
    pub sign_in: bool,
    /// Offer exactly these, never a list of the app's own.
    pub durations: Vec<Duration>,
    pub request_expires_at_ms: u64,
}

/// A program on one computer needs a password or a signature
/// (`ck-secret-local-use-statement/v1` and `v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LocalUse {
    /// The number after `/v`: 2 is a fleet statement.
    pub version: u8,
    pub request_id: String,
    /// The computer whose vault serves the request.
    pub member_id: String,
    /// The paired computer the Fonso asked from, if not the vault's own.
    pub asking_member_id: Option<String>,
    pub scope: Scope,
    /// The Fonso's id; `None` when the vault knows none for the asking scope.
    pub agent_id: Option<String>,
    pub coverage: Coverage,
    pub program: LocalProgram,
    /// The folder the program runs in. For sudo and SSH, make control, direction
    /// and zero-width characters visible before drawing it.
    pub workdir: String,
    /// Offer exactly these, never a list of the app's own.
    pub durations: Vec<Duration>,
    pub request_expires_at_ms: u64,
}

/// What the program needs, and for which account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalProgram {
    /// The sudo password goes to the command.
    Sudo {
        secret: Secret,
        /// The account the command runs as.
        user: String,
        /// Show this whole text as written, making control, direction and zero-width
        /// characters visible so the command cannot look different from what runs.
        command: String,
        /// Why the Fonso wants to run it, in its own words; draw it as carefully
        /// as the command.
        purpose: String,
        /// What the Fonso expects to happen, in its own words; may be empty. Draw
        /// it as carefully as the command.
        expects: String,
        undoable: Undoable,
    },
    /// One SSH login is signed with a saved key.
    Ssh {
        key: SshKey,
        user: String,
        host: String,
        port: u16,
        /// Show this whole text as written, making control, direction and zero-width
        /// characters visible so the command cannot look different from what runs.
        command: String,
    },
    /// A single run reads the saved password itself from standard input. Say so on
    /// the card, or let the person only decline.
    File {
        /// The password that the program gets. Its `kind` is always `agent_api_key`, the
        /// vault's word for any key or password that a person saved for Fonsos.
        secret: Secret,
        run: ProgramRun,
        /// Why the Fonso wants to run it. Make hidden characters visible as for sudo.
        purpose: String,
        /// What the Fonso expects; may be empty. Draw it as carefully as `purpose`.
        expects: String,
        undoable: Undoable,
    },
}

/// The Fonso's own word on whether the command can be undone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undoable {
    Yes,
    No,
    Unknown,
}

/// The saved key that signs an SSH login.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SshKey {
    pub credential_id: String,
    /// Changes when the key is replaced.
    pub incarnation: String,
    /// The public key's fingerprint, as SSH shows it.
    pub fingerprint: String,
}

/// The members of both families. They are read together and sorted out by
/// version afterwards, so that "not a statement at all" and "a member that this
/// version doesn't have" stay different errors.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Members {
    #[serde(rename = "v")]
    _v: String,
    request_id: String,
    member_id: String,
    #[serde(default, deserialize_with = "present")]
    mode: Option<String>,
    #[serde(default, deserialize_with = "present")]
    asking_member_id: Option<String>,
    agent_id: Option<String>,
    scope: Scope,
    coverage: String,
    secret: Option<Secret>,
    r#use: Use,
    #[serde(default, deserialize_with = "present")]
    sign_in: Option<bool>,
    durations: Vec<String>,
    request_expires_at_ms: u64,
    program: Option<Program>,
    key: Option<SshKey>,
    target: Option<Target>,
    #[serde(rename = "run")]
    _run: Option<serde::de::IgnoredAny>,
    command: Option<String>,
    workdir: Option<String>,
    purpose: Option<String>,
    expects: Option<String>,
    undoable: Option<Undoable>,
}

/// Declares an enum that reads exactly these JSON strings. Serde's own reader
/// for an enum also takes `{"sudo": null}`, which no signed statement contains.
macro_rules! word {
    ($name:ident { $($word:literal => $variant:ident),+ $(,)? }) => {
        impl TryFrom<String> for $name {
            type Error = &'static str;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                match value.as_str() {
                    $($word => Ok(Self::$variant),)+
                    _ => Err("unknown word"),
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::try_from(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
            }
        }
    };
}
pub(crate) use word;

enum Program {
    Sudo,
    Ssh,
    File,
}
word!(Program { "sudo" => Sudo, "ssh" => Ssh, "file" => File });

enum LocalWord {
    SudoPassword,
    SshSign,
    ProgramInput,
}
word!(LocalWord { "sudo_password" => SudoPassword, "ssh_sign" => SshSign, "program_input" => ProgramInput });

word!(Undoable { "yes" => Yes, "no" => No, "unknown" => Unknown });

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Target {
    Sudo {
        user: String,
    },
    Ssh {
        user: String,
        host: String,
        port: u16,
    },
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Use {
    Local(LocalWord),
    Host {
        host: String,
        // Always present: "" means every path.
        path_prefix: String,
        #[serde(default, deserialize_with = "present")]
        port: Option<u16>,
        location: String,
    },
    Origin {
        origin: String,
    },
    Rules {
        rules: Vec<StatementRule>,
        location: String,
    },
    Origins {
        origins: Vec<String>,
    },
}

impl Use {
    fn destination(self) -> Option<WrittenUse> {
        Some(match self {
            Self::Local(_) => return None,
            Self::Host {
                host,
                path_prefix,
                port,
                location,
            } => WrittenUse::Host {
                rule: StatementRule {
                    host,
                    path_prefix,
                    port,
                },
                location,
                methods: None,
            },
            Self::Origin { origin } => WrittenUse::Origin(origin),
            Self::Rules { rules, location } => WrittenUse::Rules {
                rules,
                location,
                methods: None,
            },
            Self::Origins { origins } => WrittenUse::Origins(origins),
        })
    }
}

/// Read a use or local statement whose `v` is known. The second value is the
/// first of today's rules that the statement breaks although a card stored under
/// older rules may break it.
pub(crate) fn read(version: Version, value: &Value) -> Read {
    let form = StatementError::Form;
    let local = matches!(version, Version::Local(_));
    let fleet = matches!(version, Version::Use(4) | Version::Local(2));
    let run = if local && value["program"] == "file" {
        // Check these before deserializing fields that belong to sudo or SSH,
        // so even a null or ill-typed field is refused as an extra member. The
        // program runs on the vault's own computer, so no other one can have asked.
        for member in ["command", "target", "key", "asking_member_id"] {
            if value.get(member).is_some() {
                return Err(StatementError::ProgramMember(member));
            }
        }
        if value["use"] != "program_input" {
            return Err(StatementError::ProgramMember("use"));
        }
        // An app that knows only these two would show any other asker as the Fonso.
        if value["scope"]["kind"] != "head" && value["scope"]["kind"] != "worker" {
            return Err(StatementError::ProgramMember("scope.kind"));
        }
        Some(program_run::read(value)?)
    } else {
        None
    };
    let statement: Members = members(value)?;
    // `null` says that there is no Fonso; a missing key says nothing.
    if value.get("agent_id").is_none() {
        return Err(form);
    }
    if fleet {
        // The vault of the asking computer issues a fleet statement itself, so
        // nothing is forwarded and `member_id` is always a real computer.
        if statement.mode.as_deref() != Some("fleet")
            || statement.asking_member_id.is_some()
            || !computer(&statement.member_id)
        {
            return Err(form);
        }
    } else if statement.mode.is_some() {
        return Err(form);
    }
    // A statement without it says no, so the vault never writes `false`.
    if !matches!(
        (statement.sign_in, version),
        (None, _) | (Some(true), Version::Use(4))
    ) {
        return Err(form);
    }
    let durations = statement
        .durations
        .iter()
        .map(|word| Duration::parse(word).filter(|duration| *duration != Duration::Version))
        .collect::<Option<Vec<_>>>()
        .filter(|durations| !durations.is_empty())
        .ok_or(StatementError::Durations)?;
    let coverage = Coverage::parse(&statement.coverage);

    let offered_today = !fleet
        || if local {
            durations == [Duration::Once]
        } else {
            // Lasting permissions are signed permissions of their own.
            durations.iter().all(|duration| {
                matches!(
                    duration,
                    Duration::Once | Duration::Hour | Duration::Session
                )
            })
        };
    let broken = if !ulid(&statement.request_id) {
        Some(StatementError::RequestId)
    } else if coverage == Coverage::Unknown {
        Some(StatementError::Coverage)
    } else if !offered_today {
        Some(StatementError::Durations)
    } else {
        None
    };

    match version {
        Version::Local(version) => read_local(version, value, statement, coverage, durations, run)
            .map(|body| (Body::LocalProgram(body), broken)),
        Version::Use(version) => {
            let (body, destination) =
                read_agent_secret(version, value, statement, coverage, durations)?;
            Ok((Body::AgentSecret(body), broken.or(destination)))
        }
        _ => Err(StatementError::UnknownVersion),
    }
}

fn read_agent_secret(
    version: u8,
    value: &Value,
    statement: Members,
    coverage: Coverage,
    durations: Vec<Duration>,
) -> Result<(AgentSecret, Option<StatementError>), StatementError> {
    const LOCAL_MEMBERS: [&str; 9] = [
        "program", "key", "target", "run", "command", "workdir", "purpose", "expects", "undoable",
    ];
    let form = StatementError::Form;
    let secret = statement.secret.ok_or(form)?;
    let written = statement.r#use.destination().ok_or(form)?;
    let use_fits = match version {
        1 | 2 => written.is_flat(),
        3 => !written.is_flat() && written.fits_kind(&secret.kind),
        // A fleet statement writes `use` as version 2 or 3 would for the same
        // secret, so both ways are read; both must then match the secret's kind.
        _ => written.fits_kind(&secret.kind),
    };
    if !use_fits
        || (statement.sign_in.is_some() && secret.kind != "site_login")
        || LOCAL_MEMBERS.iter().any(|name| value.get(name).is_some())
        || !(version == 4
            || asking_fits(
                version,
                statement.asking_member_id.as_deref(),
                &statement.member_id,
            ))
    {
        return Err(form);
    }
    let broken = written.check().err();
    let body = AgentSecret {
        version,
        request_id: statement.request_id,
        member_id: statement.member_id,
        asking_member_id: statement.asking_member_id,
        scope: statement.scope,
        agent_id: statement.agent_id,
        coverage,
        secret,
        destination: written.into(),
        sign_in: statement.sign_in.is_some(),
        durations,
        request_expires_at_ms: statement.request_expires_at_ms,
    };
    Ok((body, broken))
}

/// For sudo and SSH the vault checks the target and text grammar before filing.
/// File paths and arguments have their own rules, checked by `program_run::read`.
fn read_local(
    version: u8,
    value: &Value,
    statement: Members,
    coverage: Coverage,
    durations: Vec<Duration>,
    run: Option<ProgramRun>,
) -> Result<LocalUse, StatementError> {
    let form = StatementError::Form;
    let absent = |names: &[&str]| names.iter().all(|name| value.get(name).is_none());
    if statement
        .asking_member_id
        .as_deref()
        .is_some_and(|asking| !asking_computer(asking, &statement.member_id))
    {
        return Err(form);
    }
    let program = match (
        statement.program.ok_or(form)?,
        statement.r#use,
        statement.target,
    ) {
        (Program::Sudo, Use::Local(LocalWord::SudoPassword), Some(Target::Sudo { user }))
            if absent(&["key", "run"]) =>
        {
            if durations != [Duration::Once] {
                return Err(StatementError::Durations);
            }
            LocalProgram::Sudo {
                secret: statement
                    .secret
                    .filter(|secret| secret.kind == "local_program")
                    .ok_or(form)?,
                user,
                command: statement.command.ok_or(form)?,
                purpose: statement
                    .purpose
                    .filter(|purpose| !purpose.is_empty())
                    .ok_or(form)?,
                expects: statement.expects.ok_or(form)?,
                undoable: statement.undoable.ok_or(form)?,
            }
        }
        (Program::Ssh, Use::Local(LocalWord::SshSign), Some(Target::Ssh { user, host, port }))
            if absent(&["secret", "expects", "undoable", "purpose", "run"]) =>
        {
            // New vaults offer only `once`; older ones also offered these.
            let known = durations.iter().all(|duration| {
                matches!(
                    duration,
                    Duration::Once | Duration::Hour | Duration::Session
                )
            });
            if !known || durations.iter().collect::<HashSet<_>>().len() != durations.len() {
                return Err(StatementError::Durations);
            }
            LocalProgram::Ssh {
                key: statement.key.ok_or(form)?,
                user,
                host,
                port,
                command: statement.command.ok_or(form)?,
            }
        }
        (Program::File, Use::Local(LocalWord::ProgramInput), None) => {
            if durations != [Duration::Once] {
                return Err(StatementError::Durations);
            }
            LocalProgram::File {
                secret: statement
                    .secret
                    .filter(|secret| secret.kind == "agent_api_key")
                    .ok_or(StatementError::ProgramMember("secret.kind"))?,
                run: run.ok_or(StatementError::ProgramMember("run"))?,
                purpose: statement
                    .purpose
                    .filter(|purpose| !purpose.is_empty())
                    .ok_or(StatementError::ProgramMember("purpose"))?,
                expects: statement
                    .expects
                    .ok_or(StatementError::ProgramMember("expects"))?,
                undoable: statement
                    .undoable
                    .ok_or(StatementError::ProgramMember("undoable"))?,
            }
        }
        _ => return Err(form),
    };
    Ok(LocalUse {
        version,
        request_id: statement.request_id,
        member_id: statement.member_id,
        asking_member_id: statement.asking_member_id,
        scope: statement.scope,
        agent_id: statement.agent_id,
        coverage,
        program,
        workdir: statement.workdir.ok_or(form)?,
        durations,
        request_expires_at_ms: statement.request_expires_at_ms,
    })
}
