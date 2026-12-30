#![forbid(unsafe_code)]

use std::{ffi::OsStr, process::ExitCode};

use cortexkit_cli_output::{errln, outln, write_all};

mod doctor;
mod restore;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    if command.as_deref() == Some(OsStr::new("doctor")) {
        return doctor::run(&args.collect::<Vec<_>>());
    }
    if command.as_deref() == Some(OsStr::new("restore")) {
        return restore::run(&args.collect::<Vec<_>>());
    }
    if command.as_deref() == Some(OsStr::new("--version")) {
        outln!("{}", ck_cingulate::build_info::version_line());
        return ExitCode::SUCCESS;
    }
    if command.as_deref() == Some(OsStr::new("--manifest")) {
        return match serde_json::to_string(&ck_cingulate::manifest()) {
            Ok(manifest) => print_document(&format!("{manifest}\n")),
            Err(error) => {
                eprintln!("Error serializing manifest: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if command.as_deref() == Some(OsStr::new("--causes")) {
        return print_document(&ck_cingulate::causes::list().to_json());
    }
    if let Err(error) = serve() {
        eprintln!("Error: {error:?}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Print what another program reads, and fail unless all of it was written.
fn print_document(text: &str) -> ExitCode {
    match write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            errln!("Error: the output couldn't be written: {error}");
            ExitCode::FAILURE
        }
    }
}

fn logger_crates() -> cortexkit_log::Crates {
    cortexkit_log::Crates::new().own([
        "ck_cingulate",
        "cingulate_store",
        "cingulate_decode",
        "cingulate_grant",
    ])
}

fn stderr_fallback() -> Option<cortexkit_log::Handle> {
    // A global subscriber set elsewhere still records events, so leave it alone.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .try_init();
    None
}

// Logging must never keep Approvals from serving. cortexkit-log writes to stderr
// by itself when the log folder cannot be opened or written; the branches here
// cover the setup errors the library returns before it can open a segment.
fn init_logging() -> Option<cortexkit_log::Handle> {
    match cortexkit_log::init_from_env_with_crates(logger_crates()) {
        Ok(handle) => Some(handle),
        Err(cortexkit_log::InitError::ModuleIdNotInEnvironment) => {
            // Started without the daemon's SUBC_MODULE_ID (for example by hand
            // with --subc): still write into the module's conventional folder.
            match cortexkit_log::init_with_crates(
                cortexkit_log::Config::for_module(ck_cingulate::MODULE_ID),
                logger_crates(),
            ) {
                Ok(handle) => Some(handle),
                Err(error) => {
                    eprintln!("Approvals: cortexkit-log setup failed ({error}); logging to stderr");
                    stderr_fallback()
                }
            }
        }
        Err(error) => {
            if error != cortexkit_log::InitError::GlobalSubscriberAlreadySet {
                eprintln!("Approvals: cortexkit-log setup failed ({error}); logging to stderr");
                return stderr_fallback();
            }
            None
        }
    }
}

#[tokio::main]
async fn serve() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Ready before anything can log, and kept alive for the whole serve loop.
    // cortexkit-log writes lines synchronously, so nothing needs flushing at
    // exit. Lines are not copied to stderr: the daemon captures stderr, and a
    // copy would appear twice in `ck module logs`. When the log folder is
    // unavailable cortexkit-log writes only to stderr, which the daemon keeps.
    let _log = init_logging();
    // Consume the supervisor nonce before any application background tasks.
    let _nonce = subc_client_rs::launch_nonce()?;
    let resolver = std::sync::Arc::new(ck_cingulate::EntorhinalResolver::default());
    let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
        resolver: resolver.clone(),
        went_back_dir: ck_cingulate::went_back_state_dir(),
        home: if cfg!(any(target_os = "macos", target_os = "linux")) {
            std::env::var("HOME").ok()
        } else {
            None
        },
        ..Default::default()
    });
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
