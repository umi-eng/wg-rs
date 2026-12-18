fn main() {
    println!("cargo:rerun-if-env-changed=WIFI_SSID");
    println!("cargo:rerun-if-env-changed=WIFI_PASSWORD");
    println!("cargo:rerun-if-env-changed=WG_ENDPOINT");
    println!("cargo:rerun-if-env-changed=WG_PRIVATE_KEY");
    println!("cargo:rerun-if-env-changed=WG_PEER_PUBLIC_KEY");
}
