//! The modules that file requests, the records Approvals keeps, and the checksums of all samples.
//!
//! The tests are in `tests/wire/`, one module for each subject. They form one program
//! because every test program links all of Approvals, which costs more than most of
//! the tests themselves.

#[path = "support/consent_requester_astrocyte_run.rs"]
mod consent_requester_astrocyte_run;
#[path = "support/consent_requester_callosum.rs"]
mod consent_requester_callosum;
#[path = "support/consent_requester_engram.rs"]
mod consent_requester_engram;
#[path = "support/consent_requester_prefrontal.rs"]
mod consent_requester_prefrontal;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
#[path = "support/presence.rs"]
mod presence;
#[path = "support/requester.rs"]
mod requester;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

#[path = "support/whole_corpus.rs"]
mod whole_corpus;

mod wire {
    mod consent_requester_astrocyte;
    mod consent_requester_astrocyte_run;
    mod consent_requester_callosum;
    mod consent_requester_engram;
    mod consent_requester_prefrontal;
    mod contracts;
    mod pins;
    mod presence;
    mod records;
    mod requester;
    mod requester_contract;
    mod worker_consent;
}
