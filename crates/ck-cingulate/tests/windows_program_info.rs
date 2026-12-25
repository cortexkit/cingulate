//! Windows shows people "Approvals" and an icon instead of `ck-cingulate.exe`.
#![cfg(windows)]

use cortexkit_windows_program_info::{check_program, module_name, Program};

#[test]
fn windows_shows_the_programs_name_version_and_icon() {
    check_program(
        env!("CARGO_BIN_EXE_ck-cingulate").as_ref(),
        &Program {
            file: "ck-cingulate",
            description: module_name("cingulate"),
            version: env!("CARGO_PKG_VERSION"),
        },
    )
    .unwrap_or_else(|wrong| panic!("{wrong}"));
}
