fn main() {
    if let Ok(target) = std::env::var("TARGET") {
        println!("cargo:rustc-env=BUILD_TARGET={target}");
    }
    if let Ok(git_ref) = std::env::var("GIT_REF") {
        println!("cargo:rustc-env=GIT_REF={git_ref}");
    }
    if let Ok(build_date) = std::env::var("BUILD_DATE") {
        println!("cargo:rustc-env=BUILD_DATE={build_date}");
    }
}
