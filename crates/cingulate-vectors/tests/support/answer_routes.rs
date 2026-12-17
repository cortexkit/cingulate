use ck_cingulate::MODULE_ID;
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, ScopeAttributes, ScopeKind,
        ScopeStamp,
    },
    BindIdentity, Principal, RouteTarget,
};

pub const DEVICE: &str = "11111111111111111111111111111111";

pub fn local_bind() -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(17, 1),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new("local-desktop", "sample-session"),
    )
    .with_principal(Principal::Direct)
    .with_peer(RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))))
}

pub fn paired_bind() -> RouteBindRequest {
    paired_operator(FederatedPeerClass::App, "app", 19)
}

pub fn phone_bind() -> RouteBindRequest {
    paired_operator(FederatedPeerClass::Phone, "phone", 21)
        .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into())))
}

fn paired_operator(class: FederatedPeerClass, peer: &str, channel: u16) -> RouteBindRequest {
    let callosum = super::worker::principal("callosum");
    let scope = ScopeStamp::new(callosum.clone(), "sample-pair", 1, ScopeKind::Federated)
        .with_attributes(
            ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
                class,
                DEVICE.into(),
                "sample-pair".into(),
                "Example device".into(),
            ))),
        )
        .with_parent_state(Some(ParentState::Linked));
    RouteBindRequest::new(
        RouteHandle::detached(channel, 3),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(format!("fed-{peer}:{DEVICE}"), "sample-session"),
    )
    .with_principal(callosum)
    .with_scope(scope)
}
