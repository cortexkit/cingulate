use cingulate_grant::{Decision, Holder};

use super::*;

#[path = "grant_variants_batch_v2.rs"]
pub mod v2;

const FEATURE: &str = "grant-card-batch";
const EARLIEST: u64 = NOW + 100_000;

fn inputs() -> [GrantInput; 5] {
    let head_only = inputs::agent_secret();
    let mut with_workers = head_only.clone();
    let Holder::Agent { workers, .. } = &mut with_workers.rows[0].holder else {
        unreachable!()
    };
    *workers = Some(true);
    with_workers.rows[0].subject.id = "artifact-token".into();

    let mut remote_flow = inputs::flow_site();
    let Holder::Flow { machine_id, .. } = &mut remote_flow.rows[0].holder else {
        unreachable!()
    };
    *machine_id = PAIRED.into();
    remote_flow.computers = vec![PAIRED.into()];

    let mut records = [
        head_only,
        with_workers,
        inputs::flow_api(),
        remote_flow,
        inputs::grouped(),
    ];
    for (index, input) in records.iter_mut().enumerate() {
        // Deliberately use nonascending grant IDs, to catch order from a SQL scan.
        input.grant_id = format!("{:02x}", 0x40 - index).repeat(16);
        input.decision = Decision::KeepExisting;
    }
    records
}

fn filing() -> Value {
    let records = inputs()
        .into_iter()
        .enumerate()
        .map(|(index, input)| entry(input, if index == 2 { EARLIEST } else { DELIVERY }))
        .collect::<Vec<_>>();
    json!({"kind":"grant","grant":{"records":records}})
}
