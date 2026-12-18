fn main() {
    println!("cargo:rerun-if-changed=../../VERSION");
    println!(
        "cargo:rustc-env=BUILD_TARGET={}",
        std::env::var("TARGET").unwrap()
    );
    // The release version lives in the repository VERSION file; the Cargo package version stays 0.1.0.
    let version = std::fs::read_to_string("../../VERSION")
        .expect("repository VERSION must be readable")
        .trim()
        .to_owned();
    println!("cargo:rustc-env=MNSCLOUD_AGENT_VERSION={version}");
}
