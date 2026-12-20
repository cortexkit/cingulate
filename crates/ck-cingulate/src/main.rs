#![forbid(unsafe_code)]

use std::{ffi::OsStr, process::ExitCode};

mod doctor;

fn production_options(
    resolver: std::sync::Arc<ck_cingulate::EntorhinalResolver>,
) -> ck_cingulate::Options {
    ck_cingulate::Options {
        resolver,
        ..Default::default()
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    if command.as_deref() == Some(OsStr::new("doctor")) {
        return doctor::run(&args.collect::<Vec<_>>());
    }
    if command.as_deref() == Some(OsStr::new("--version")) {
        println!("{}", ck_cingulate::build_info::version_line());
        return ExitCode::SUCCESS;
    }
    if command.as_deref() == Some(OsStr::new("--manifest")) {
        return match serde_json::to_string(&ck_cingulate::manifest()) {
            Ok(manifest) => {
                println!("{manifest}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Error serializing manifest: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Err(error) = serve() {
        eprintln!("Error: {error:?}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[tokio::main]
async fn serve() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Consume the supervisor nonce before any application background tasks.
    let _nonce = subc_client_rs::launch_nonce()?;
    // The daemon captures stderr as this module's log. Without a subscriber every
    // tracing event, including the one line logged per refusal, is dropped.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .init();
    let resolver = std::sync::Arc::new(ck_cingulate::EntorhinalResolver::default());
    let handler = ck_cingulate::Handler::new(production_options(resolver.clone()));
    let (module, serving) =
        subc_client_rs::serve_from_env_with_handle(ck_cingulate::manifest(), handler.clone())
            .await?;
    let runtime = std::sync::Arc::new(ck_cingulate::DaemonAccessRuntime::new(module));
    handler.start_bus_publisher(runtime.clone());
    handler.set_access_runtime(runtime.clone());
    resolver.set_runtime(runtime.clone());
    handler.set_permissions_runtime(runtime);
    serving.await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn production_uses_entorhinal_resolver() {
        let resolver = Arc::new(ck_cingulate::EntorhinalResolver::default());
        let expected: Arc<dyn ck_cingulate::Resolver> = resolver.clone();
        assert!(Arc::ptr_eq(
            &production_options(resolver).resolver,
            &expected
        ));
    }
}
