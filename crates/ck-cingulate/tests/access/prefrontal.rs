use super::*;

#[tokio::test]
async fn prefrontal_relays_escalation_and_can_withdraw() {
    let f = Fixture::new(true).await;
    let asker = stamp("aft", ScopeKind::Worker);
    let id = f.ask(&asker, request(Some("allow"))).await;
    assert_eq!(
        f.audit(&id)["identity"]["scope_owner"],
        "reserved:prefrontal"
    );
    let relayer = Stamp::from_principal(Some(&principal("prefrontal")));
    assert_eq!(
        f.ok(
            &relayer,
            "consent.answer",
            json!({
                "elicitation_id":id,"answer":"escalate","answered_by":head()
            })
        )
        .await["ok"],
        true
    );
    assert_eq!(
        f.ok(
            &relayer,
            "consent.answer",
            json!({
                "elicitation_id":id,"answer":"deny","answered_by":head()
            })
        )
        .await["ok"],
        true
    );
    assert_eq!(f.get(&id).await["outcome"], "deny");

    let mut req = request(Some("allow"));
    req["call_key"] = json!("withdraw");
    let id = f.ask(&asker, req).await;
    f.ok(&relayer, "consent.withdraw", json!({"elicitation_id":id}))
        .await;
    assert_eq!(f.get(&id).await["outcome"], "access_withdrawn");
}

#[tokio::test]
async fn prefrontal_admits_requesters_outcomes_and_worker_scope_owners() {
    let f = Fixture::new(true).await;
    let requester = stamp("prefrontal", ScopeKind::Worker);
    // A flow install on a worker derives its subject from the supervising head.
    let vector: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/flow-install-secrets-v2/filing.json"
    ))
    .unwrap();
    let id = f.ask(&requester, vector["params"].clone()).await;
    let notice: Value = serde_json::from_str(&f.card_notices(&id)[0].2).unwrap();
    assert_eq!(notice["fields"]["subject"], "agent-head");
    let mut package = consent_card();
    package["kind"] = json!("package");
    package["package"] = json!({"package":"example","version":1,"code_hash":"a".repeat(64),"script":"private script","manifest_json":"{}"});
    f.ask(&requester, package).await;
    let relayer = Stamp::from_principal(Some(&principal("prefrontal")));
    f.ok(&relayer, "consent.outcomes", json!({"since":0})).await;
    let f = Fixture::new(true).await;
    assert!(f
        .call(
            &Stamp::from_principal(Some(&principal("aft"))),
            "consent.outcomes",
            json!({"since":0})
        )
        .await
        .is_err());
}
