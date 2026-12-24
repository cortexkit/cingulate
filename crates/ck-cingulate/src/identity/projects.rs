//! Project names are display-only and come from Entorhinal, never card scope text.
use super::*;
use cortexkit_project_identity::{
    EnumerateParams, EnumerateReply, Outcome, Request, ResolveProjectIdParams,
    ResolveProjectIdReply, Via,
};

#[async_trait]
pub(super) trait ProjectRuntime: Send + Sync {
    async fn resolve_project_id(
        &self,
        params: ResolveProjectIdParams,
    ) -> Result<ResolveProjectIdReply, Failure>;
    async fn enumerate(&self, params: EnumerateParams) -> Result<EnumerateReply, Failure>;
}

struct Registry {
    at: i64,
    names: HashMap<String, String>,
    roots: HashMap<String, Option<String>>,
}

pub(super) struct ProjectNames {
    clock: Arc<dyn Clock>,
    pub(super) runtime: StdMutex<Option<Arc<dyn ProjectRuntime>>>,
    registry: Mutex<Option<Registry>>,
}

impl ProjectNames {
    pub(super) fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            runtime: StdMutex::new(None),
            registry: Mutex::new(None),
        }
    }

    pub(super) fn set_runtime(&self, runtime: Arc<DaemonAccessRuntime>) {
        *self.runtime.lock().expect("project runtime lock") = Some(runtime);
    }

    pub(super) async fn name(&self, project_id: &str) -> Option<String> {
        tokio::time::timeout(LOOKUP_TIMEOUT, self.lookup(project_id))
            .await
            .ok()?
            .ok()?
    }

    pub(super) async fn names_by_root(&self, roots: BTreeSet<String>) -> BTreeMap<String, String> {
        tokio::time::timeout(LOOKUP_TIMEOUT, async {
            let mut registry = self.registry.lock().await;
            let registry = self.registry(&mut registry).await.ok()?;
            Some(
                roots
                    .into_iter()
                    .filter_map(|root| {
                        let name = registry.roots.get(&root)?.clone()?;
                        Some((root, name))
                    })
                    .collect(),
            )
        })
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
    }

    async fn lookup(&self, project_id: &str) -> Result<Option<String>, Failure> {
        let runtime = self
            .runtime
            .lock()
            .expect("project runtime lock")
            .clone()
            .ok_or(Failure::Unavailable)?;
        let resolved = runtime
            .resolve_project_id(ResolveProjectIdParams::new(project_id.to_owned()))
            .await?;
        if resolved.gone {
            return Ok(None);
        }
        let current_id = match resolved.via {
            Via::Alias => resolved.project_id.as_str(),
            Via::Current if resolved.project_id == project_id => project_id,
            _ => return Err(Failure::Decode),
        };
        let mut registry = self.registry.lock().await;
        Ok(self
            .registry(&mut registry)
            .await?
            .names
            .get(current_id)
            .filter(|name| !name.trim().is_empty())
            .cloned())
    }

    async fn registry<'a>(
        &self,
        registry: &'a mut Option<Registry>,
    ) -> Result<&'a Registry, Failure> {
        if registry
            .as_ref()
            .is_none_or(|registry| self.clock.now_ms().saturating_sub(registry.at) >= CACHE_MS)
        {
            let runtime = self
                .runtime
                .lock()
                .expect("project runtime lock")
                .clone()
                .ok_or(Failure::Unavailable)?;
            let reply = runtime.enumerate(EnumerateParams::new(None)).await?;
            let mut names = HashMap::new();
            let mut roots = HashMap::new();
            for project in reply.projects {
                for root in project.roots {
                    // A location shared by differently named projects has no single name.
                    roots
                        .entry(root)
                        .and_modify(|name: &mut Option<String>| {
                            if name.as_deref() != Some(&project.name) {
                                *name = None;
                            }
                        })
                        .or_insert_with(|| Some(project.name.clone()));
                }
                names.insert(project.project_id, project.name);
            }
            *registry = Some(Registry {
                at: self.clock.now_ms(),
                names,
                roots,
            });
        }
        Ok(registry.as_ref().expect("loaded project registry"))
    }
}

pub(super) fn decode_project_reply<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, Failure> {
    match serde_json::from_slice::<Outcome<T>>(bytes).map_err(|_| Failure::Decode)? {
        Outcome::Success(success) => Ok(success.result),
        Outcome::Refusal(_) => Err(Failure::Refused),
        _ => Err(Failure::Decode),
    }
}

#[async_trait]
impl ProjectRuntime for DaemonAccessRuntime {
    async fn resolve_project_id(
        &self,
        params: ResolveProjectIdParams,
    ) -> Result<ResolveProjectIdReply, Failure> {
        decode_project_reply(
            &self
                .identity_request(Request::new("resolve_project_id", params))
                .await?,
        )
    }

    async fn enumerate(&self, params: EnumerateParams) -> Result<EnumerateReply, Failure> {
        decode_project_reply(
            &self
                .identity_request(Request::new("enumerate", params))
                .await?,
        )
    }
}
