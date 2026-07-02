use std::env;
use std::path::PathBuf;

fn truthy_env(name: &str) -> bool {
    match env::var(name) {
        Ok(v) => matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON"),
        Err(_) => false,
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=EBUT_ENABLE_EXTERNAL_ELLIGATOR");
    println!("cargo:rerun-if-env-changed=EBUT_RISTRETTO_ELGAMAL_LIB_DIR");
    println!("cargo:rerun-if-env-changed=EBUT_RISTRETTO_ELGAMAL_INCLUDE_DIR");
    println!("cargo:rustc-check-cfg=cfg(ebut_external_elligator_codec)");

    // Normal EBUT builds/tests MUST NOT link the native C Elligator codec just
    // because a stale EBUT_RISTRETTO_ELGAMAL_LIB_DIR happens to be present in
    // the shell.  Native linking is enabled only by this explicit opt-in:
    //
    //   EBUT_ENABLE_EXTERNAL_ELLIGATOR=1
    //
    // This avoids surprising `cargo test --all-features` linker failures and
    // keeps the Option-1 codec fail-closed when the native library is not
    // intentionally enabled.
    if !truthy_env("EBUT_ENABLE_EXTERNAL_ELLIGATOR") {
        return;
    }

    let lib_dir = match env::var("EBUT_RISTRETTO_ELGAMAL_LIB_DIR") {
        Ok(v) => PathBuf::from(v),
        Err(_) => {
            panic!(
                "EBUT_ENABLE_EXTERNAL_ELLIGATOR=1 requires \
                 EBUT_RISTRETTO_ELGAMAL_LIB_DIR=/path/to/libristretto_elgamal.a"
            );
        }
    };

    if !lib_dir.exists() {
        panic!(
            "EBUT_RISTRETTO_ELGAMAL_LIB_DIR does not exist: {}",
            lib_dir.display()
        );
    }

    let static_lib = lib_dir.join("libristretto_elgamal.a");
    if !static_lib.exists() {
        panic!(
            "missing native static library: {}. Run ./scripts/install_libristretto_elgamal.sh first.",
            static_lib.display()
        );
    }

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=ristretto_elgamal");
    // The pinned C implementation uses OpenSSL SHA routines and OpenMP.
    println!("cargo:rustc-link-lib=dylib=crypto");
    println!("cargo:rustc-link-lib=dylib=ssl");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        println!("cargo:rustc-link-lib=dylib=gomp");
    }
    println!("cargo:rustc-cfg=ebut_external_elligator_codec");
}
