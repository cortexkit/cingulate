//! Signed permissions on an ordinary card: behind an option, and behind what a
//! person ticks in a section of `card_picks`.
//!
//! The filer sends the unsigned record of an option as on a grant card. For a
//! section it says who stands behind each option, and [`PickedGrant`] builds the
//! records from what was ticked.

use std::collections::BTreeSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{allowed_on_ordinary_cards, Decision, GrantPayload, PickedGrant};
use serde_json::{Map, Value};

use crate::{
    grant::{decode_entry, invalid, joined_names, subject_names, SubjectNames},
    option_label_fits, ConsentRequest, GrantCardBody, Refusal, SignedThings,
};

const MAX_OPTIONS: usize = 3;
const MAX_OPTION_ROWS: usize = 16;
/// How many records one answer can sign.
const MAX_RECORDS: usize = 32;

/// One permission of an ordinary card, with the record that a device signs.
#[derive(Debug, Clone)]
pub struct OptionGrant {
    pub grant_id: String,
    /// The key of the section whose ticked options the record is for. `None` for
    /// the record of an option of the card.
    pub section: Option<String>,
    /// The module whose list the section shows, if the filer named one.
    pub provider_module: Option<String>,
    pub body: GrantCardBody,
    /// The filed `grant` object that this comes from.
    path: String,
}

impl OptionGrant {
    /// The filed object that holds the members of the record.
    fn record_members(&self) -> String {
        match self.section {
            None => format!("{}.record_b64url", self.path),
            Some(_) => self.path.clone(),
        }
    }

    /// The filed object that holds the members of the payload.
    fn payload_members(&self) -> String {
        match self.section {
            None => format!("{}.payload_b64url", self.path),
            Some(_) => self.path.clone(),
        }
    }

    /// Where the filing says when the permission ends.
    pub fn expiry_field(&self) -> String {
        format!("{}.expires_at_ms", self.payload_members())
    }

    /// Refuse a permission that is issued by another module than the allowed ones.
    pub fn check_issuer(&self, allowed: impl Fn(&str) -> bool) -> Result<(), Refusal> {
        let payload = self.body.payload()?;
        for (members, issuer) in [
            (self.record_members(), self.body.record_issuer()?),
            (self.payload_members(), payload.issuer().to_owned()),
        ] {
            if !allowed(&issuer) {
                return Err(invalid(
                    &format!("{members}.issuer"),
                    "must be the filing module, or the section's provider_module on a card of Agents and Projects",
                ));
            }
        }
        Ok(())
    }
}

/// What an answer signs that takes these permissions.
pub fn option_signed_things(grants: &[OptionGrant]) -> SignedThings<'_> {
    SignedThings {
        records: grants
            .iter()
            .map(|grant| (grant.grant_id.clone(), &grant.body))
            .collect(),
        vault_envelope: false,
    }
}

fn members<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Checked on the raw filing, so that a refusal can name the member. The shape of
/// `card_picks` was checked before. A card with a sign-in button can't have any
/// permission: it takes neither picks nor an option that allows something.
pub(crate) fn validate_fields(body: &Value) -> Result<(), Refusal> {
    let consent = body.get("kind").and_then(Value::as_str) == Some("consent");
    let mut signed_options = 0;
    let mut grant_ids = BTreeSet::new();
    for (index, option) in members(body, "options").enumerate() {
        let path = format!("options[{index}].grant");
        let (grant, label) = (option.get("grant"), option.get("local_label"));
        if grant.is_none() && label.is_none() {
            continue;
        }
        if !consent {
            return Err(invalid(&path, "requires consent kind"));
        }
        let Some(grant) = grant else {
            return Err(invalid(&path, "required with local_label"));
        };
        let label_path = format!("options[{index}].local_label");
        let label = label.ok_or_else(|| invalid(&label_path, "required with grant"))?;
        if !label
            .as_str()
            .is_some_and(|label| !label.trim().is_empty() && option_label_fits(label))
        {
            return Err(invalid(
                &label_path,
                "must be 1-200 characters, without control characters",
            ));
        }
        if option.get("effect").and_then(Value::as_str) != Some("grant") {
            return Err(invalid(&path, "requires effect grant"));
        }
        if option.get("once").is_some() {
            return Err(invalid(&path, "not allowed together with once"));
        }
        let grant_id = validate_option_grant(grant, &path)?;
        if !grant_ids.insert(grant_id) {
            return Err(invalid(
                &format!("{path}.payload_b64url.grant_id"),
                "repeats an earlier grant id",
            ));
        }
        signed_options += 1;
        if signed_options > MAX_OPTIONS {
            return Err(invalid(&path, "at most 3 options of a card can have one"));
        }
    }
    let mut records = signed_options.min(1);
    for (index, section) in body
        .get("card_picks")
        .into_iter()
        .flat_map(|picks| members(picks, "sections"))
        .enumerate()
    {
        let Some(grant) = section.get("grant") else {
            continue;
        };
        let path = format!("card_picks.sections[{index}].grant");
        for (at, grant_id) in validate_section_grant(section, grant, &path)?
            .into_iter()
            .enumerate()
        {
            records += 1;
            if !grant_ids.insert(grant_id) {
                return Err(invalid(
                    &format!("{path}.records[{at}].grant_id"),
                    "repeats an earlier grant id",
                ));
            }
        }
        if records > MAX_RECORDS {
            return Err(invalid(
                &format!("{path}.records"),
                "one answer could sign more than 32 permissions",
            ));
        }
    }
    Ok(())
}

/// The grant id of a valid permission behind an option.
fn validate_option_grant(grant: &Value, path: &str) -> Result<String, Refusal> {
    let mut entry = grant.clone();
    let names = entry
        .as_object_mut()
        .and_then(|entry| entry.remove("subject_names"));
    let entry = decode_entry(&entry, path)?;
    let payload = entry.payload_at(path, &entry.record(path)?)?;
    let refuse = |member: &str, detail: &str| {
        Err(invalid(&format!("{path}.payload_b64url.{member}"), detail))
    };
    if payload.decision() != Decision::Use {
        return refuse("decision", "must be use");
    }
    let rows = payload.rows();
    if rows.len() > MAX_OPTION_ROWS {
        return refuse("rows", "must hold 1 to 16 rows");
    }
    for (index, row) in rows.iter().enumerate() {
        if let Err(refusal) = allowed_on_ordinary_cards(row) {
            return refuse(
                &format!("rows[{index}].{}", refusal.field),
                "has a card of its own and can't stand on this one",
            );
        }
        if row.holder() != rows[0].holder() {
            return refuse(
                &format!("rows[{index}].holder"),
                "must equal the holder of the first row",
            );
        }
    }
    let grant_id = payload.grant_id().to_owned();
    subject_names(names.as_ref(), &format!("{path}.subject_names"), &[payload])?;
    Ok(grant_id)
}

/// The grant ids of the valid permissions behind the options of a section.
fn validate_section_grant(
    section: &Value,
    grant: &Value,
    path: &str,
) -> Result<Vec<String>, Refusal> {
    let offer = PickedGrant::decode(grant)
        .map_err(|refusal| invalid(&joined(path, &refusal.field), refusal.code))?;
    let listed: BTreeSet<_> = members(section, "options")
        .filter_map(|option| option["id"].as_str())
        .collect();
    for (index, mut options) in offer.options().enumerate() {
        if let Some(option) = options.find(|option| !listed.contains(option)) {
            return Err(invalid(
                &format!("{path}.records[{index}].holders.{option}"),
                "names no option of this section",
            ));
        }
    }
    let ids: Vec<_> = listed.into_iter().collect();
    let mut payloads = Vec::new();
    for body in picked_bodies(&offer, &ids)? {
        payloads.push(body.payload()?);
    }
    subject_names(
        grant.get("subject_names"),
        &format!("{path}.subject_names"),
        &payloads,
    )?;
    Ok(payloads
        .iter()
        .map(|payload| payload.grant_id().to_owned())
        .collect())
}

fn joined(path: &str, field: &str) -> String {
    if field == "$" {
        path.to_owned()
    } else {
        format!("{path}.{field}")
    }
}

fn picked_bodies(offer: &PickedGrant, ticked: &[&str]) -> Result<Vec<GrantCardBody>, Refusal> {
    Ok(offer
        .records(ticked)
        .map_err(|refusal| invalid(&joined("card_picks", &refusal.field), refusal.code))?
        .into_iter()
        .map(|picked| GrantCardBody {
            record_b64url: URL_SAFE_NO_PAD.encode(picked.record),
            payload_b64url: URL_SAFE_NO_PAD.encode(picked.payload),
            subject_names: None,
        })
        .collect())
}

/// The options that count as ticked when a card's records are built.
enum Ticked<'a> {
    All,
    Of(Option<&'a Value>),
}

impl ConsentRequest {
    fn sections(&self) -> impl Iterator<Item = &Value> {
        self.card_picks
            .iter()
            .flat_map(|picks| members(picks, "sections"))
    }

    pub fn has_option_grants(&self) -> bool {
        self.options.iter().any(|option| option.grant.is_some())
            || self
                .sections()
                .any(|section| section.get("grant").is_some())
    }

    fn option_grant(&self, choice: Option<&str>) -> Result<Vec<OptionGrant>, Refusal> {
        let mut grants = Vec::new();
        for (index, option) in self.options.iter().enumerate() {
            let Some(body) = option.grant.as_ref() else {
                continue;
            };
            if choice.is_none_or(|choice| choice == option.id) {
                grants.push(OptionGrant {
                    grant_id: body.payload()?.grant_id().to_owned(),
                    section: None,
                    provider_module: None,
                    body: body.clone(),
                    path: format!("options[{index}].grant"),
                });
            }
        }
        Ok(grants)
    }

    fn picked_grants(&self, ticked: Ticked<'_>) -> Result<Vec<OptionGrant>, Refusal> {
        let mut grants = Vec::new();
        for (index, section) in self.sections().enumerate() {
            let Some(grant) = section.get("grant") else {
                continue;
            };
            let key = section["key"].as_str().expect("validated section key");
            let path = format!("card_picks.sections[{index}].grant");
            let offer = PickedGrant::decode(grant)
                .map_err(|refusal| invalid(&joined(&path, &refusal.field), refusal.code))?;
            let ids: Vec<_> = match ticked {
                Ticked::All => members(section, "options")
                    .filter_map(|option| option["id"].as_str())
                    .collect(),
                Ticked::Of(selections) => selections
                    .into_iter()
                    .flat_map(|selections| members(selections, key))
                    .filter_map(Value::as_str)
                    .collect(),
            };
            let names = offered_names(grant);
            for mut body in picked_bodies(&offer, &ids)? {
                body.subject_names = names.clone();
                grants.push(OptionGrant {
                    grant_id: body.payload()?.grant_id().to_owned(),
                    section: Some(key.to_owned()),
                    provider_module: section
                        .get("provider_module")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    body,
                    path: path.clone(),
                });
            }
        }
        Ok(grants)
    }

    /// Every permission of an ordinary card, the ones behind a section with all of
    /// its options ticked.
    pub fn option_grants(&self) -> Result<Vec<OptionGrant>, Refusal> {
        let mut grants = self.option_grant(None)?;
        grants.extend(self.picked_grants(Ticked::All)?);
        Ok(grants)
    }

    /// The permissions behind the ticked options, in the order in which an answer
    /// signs them. The caller checks the ticks.
    pub fn picked_option_grants(
        &self,
        selections: Option<&Value>,
    ) -> Result<Vec<OptionGrant>, Refusal> {
        self.picked_grants(Ticked::Of(selections))
    }

    /// The permissions that an answer takes, in the order in which it signs them:
    /// the one of the chosen option, then the picked ones. The caller checks the
    /// ticks. Declining takes nothing.
    pub fn taken_option_grants(
        &self,
        choice: &str,
        selections: Option<&Value>,
    ) -> Result<Vec<OptionGrant>, Refusal> {
        let takes = self
            .options
            .iter()
            .any(|option| option.id == choice && option.effect != "decline");
        if !takes {
            return Ok(Vec::new());
        }
        let mut grants = self.option_grant(Some(choice))?;
        grants.extend(self.picked_option_grants(selections)?);
        Ok(grants)
    }

    /// The most permissions that one answer to this card can sign.
    pub fn most_signed_option_grants(&self) -> usize {
        let option = self.options.iter().any(|option| option.grant.is_some());
        let picked = self.sections().map(|section| {
            let most = section["max"].as_u64().unwrap_or(0);
            let records = section
                .get("grant")
                .map_or(0, |grant| members(grant, "records").count());
            records.min(usize::try_from(most).unwrap_or(usize::MAX))
        });
        usize::from(option) + picked.sum::<usize>()
    }

    /// The earliest delivery deadline of the card's permissions, which bounds the
    /// card. A passed deadline or a filed card expiry after one refuses the filing.
    pub fn option_grants_delivery(
        &self,
        now_ms: i64,
        ttl_ms: Option<i64>,
    ) -> Result<Option<i64>, Refusal> {
        let mut earliest: Option<i64> = None;
        for grant in self.option_grants()? {
            let members = grant.record_members();
            let record = grant.body.record(&grant.path)?;
            let delivery = grant.body.delivery(&record, &members, now_ms)?;
            if ttl_ms.is_some_and(|ttl| now_ms.saturating_add(ttl) > delivery) {
                return Err(invalid(
                    "expires_in_ms",
                    format!("card expiry exceeds {members}.deliver_until_ms"),
                ));
            }
            earliest = Some(earliest.map_or(delivery, |earliest| earliest.min(delivery)));
        }
        Ok(earliest)
    }

    /// This filing's permissions without what differs when the same is filed again:
    /// ids, times of issue and delivery, and names that are only for display. The
    /// ones of sections come by section key.
    pub fn comparable_option_grants(&self) -> Vec<(String, Value)> {
        let options = self.options.iter().filter_map(|option| {
            let grant = comparable_record(option.grant.as_ref()?);
            Some((format!("option:{}", option.id), grant))
        });
        let sections = self.sections().filter_map(|section| {
            let grant = comparable_offer(section.get("grant")?);
            Some((
                format!("section:{}", section["key"].as_str().unwrap_or_default()),
                grant,
            ))
        });
        let mut grants: Vec<_> = options.chain(sections).collect();
        grants.sort_by(|a, b| a.0.cmp(&b.0));
        grants
    }

    /// Take the display names of a newer filing of the same card.
    pub fn take_names_of(&mut self, newer: &Self) {
        if newer.target.id.is_some() {
            self.target.id.clone_from(&newer.target.id);
        }
        if let (Some(grant), Some(newer)) = (&mut self.grant, &newer.grant) {
            grant.set_subject_names(grant.joined_subject_names(newer));
        }
        for option in &mut self.options {
            let newer = newer.options.iter().find(|newer| newer.id == option.id);
            if let (Some(grant), Some(newer)) = (
                &mut option.grant,
                newer.and_then(|newer| newer.grant.as_ref()),
            ) {
                grant.subject_names =
                    joined_names(grant.subject_names.as_ref(), newer.subject_names.as_ref());
            }
        }
        for (grant, newer) in self.section_grants_with(newer) {
            let names = joined_names(offered_names(grant).as_ref(), offered_names(newer).as_ref());
            if let Some(names) = names {
                grant["subject_names"] = serde_json::json!(names);
            }
        }
    }

    /// Take the permissions of an earlier filing of the same card, whose records
    /// may already be on somebody's screen, with the names that count now. The
    /// caller has compared the two.
    pub fn keep_permissions_of(&mut self, earlier: &Self) {
        let mut kept = earlier.clone();
        kept.take_names_of(self);
        if kept.grant.is_some() {
            self.grant.clone_from(&kept.grant);
        }
        for option in self.options.iter_mut().filter(|o| o.grant.is_some()) {
            if let Some(kept) = kept.options.iter().find(|kept| kept.id == option.id) {
                option.grant.clone_from(&kept.grant);
            }
        }
        for (grant, kept) in self.section_grants_with(&kept) {
            grant.clone_from(kept);
        }
    }

    /// The offers behind this card's sections, each with the one behind the same
    /// section of `other`.
    fn section_grants_with<'a>(
        &'a mut self,
        other: &'a Self,
    ) -> impl Iterator<Item = (&'a mut Value, &'a Value)> {
        self.card_picks
            .as_mut()
            .and_then(|picks| picks.get_mut("sections"))
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
            .filter_map(|section| {
                let twin = other
                    .sections()
                    .find(|twin| twin["key"] == section["key"])?
                    .get("grant")?;
                Some((section.get_mut("grant")?, twin))
            })
    }
}

fn offered_names(grant: &Value) -> Option<SubjectNames> {
    serde_json::from_value(grant.get("subject_names")?.clone()).ok()
}

fn comparable_record(grant: &GrantCardBody) -> Value {
    let object = |encoded: &str| -> Map<String, Value> {
        URL_SAFE_NO_PAD
            .decode(encoded)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    };
    let mut record = object(&grant.record_b64url);
    for member in ["id", "issued_at_ms", "deliver_until_ms", "payload_digest"] {
        record.remove(member);
    }
    let mut payload = object(&grant.payload_b64url);
    payload.remove("grant_id");
    Value::Array(vec![record.into(), payload.into()])
}

/// Lists whose order makes no difference to a record are compared as sets.
fn comparable_offer(grant: &Value) -> Value {
    fn sort(list: Option<&mut Value>) {
        if let Some(list) = list.and_then(Value::as_array_mut) {
            list.sort_by_cached_key(Value::to_string);
            list.dedup();
        }
    }
    let mut grant = grant.clone();
    if let Some(offer) = grant.as_object_mut() {
        for member in ["issued_at_ms", "deliver_until_ms", "subject_names"] {
            offer.remove(member);
        }
        sort(offer.get_mut("computers"));
        sort(offer.get_mut("access"));
        for record in offer
            .get_mut("records")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object_mut)
        {
            record.remove("grant_id");
            for holder in record
                .get_mut("holders")
                .and_then(Value::as_object_mut)
                .into_iter()
                .flat_map(|holders| holders.values_mut())
                .filter_map(Value::as_object_mut)
            {
                sort(holder.get_mut("replaces"));
                if holder.get("replaces") == Some(&Value::Array(vec![])) {
                    holder.remove("replaces");
                }
            }
        }
    }
    grant
}

/// The payloads of permissions, for whoever says in words what they allow.
pub fn option_grant_payloads(grants: &[OptionGrant]) -> Result<Vec<GrantPayload>, Refusal> {
    grants.iter().map(|grant| grant.body.payload()).collect()
}
