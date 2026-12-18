fn main() {
    println!("cargo:rerun-if-changed=../../VERSION");
    println!("cargo:rerun-if-env-changed=MNSCLOUD_AGENT_GIT_REF");
    println!("cargo:rerun-if-env-changed=MNSCLOUD_AGENT_BUILD_DATE");
    if let Ok(target) = std::env::var("TARGET") {
        println!("cargo:rustc-env=BUILD_TARGET={target}");
    }
    let version = std::fs::read_to_string("../../VERSION")
        .expect("repository VERSION must be readable")
        .trim()
        .to_owned();
    println!("cargo:rustc-env=MNSCLOUD_AGENT_VERSION={version}");
    println!(
        "cargo:rustc-env=MNSCLOUD_AGENT_GIT_REF={}",
        std::env::var("MNSCLOUD_AGENT_GIT_REF").unwrap_or_else(|_| "unknown".into())
    );
    println!(
        "cargo:rustc-env=MNSCLOUD_AGENT_BUILD_DATE={}",
        std::env::var("MNSCLOUD_AGENT_BUILD_DATE").unwrap_or_else(|_| "unknown".into())
    );
}
