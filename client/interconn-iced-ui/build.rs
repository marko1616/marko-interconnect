use std::path::PathBuf;

const REQUIRED_FONTS: &[&str] = &[
    "HarmonyOS_Sans_SC_Regular.ttf",
    "HarmonyOS_Sans_SC_Medium.ttf",
    "HarmonyOS_Sans_SC_Bold.ttf",
    "HarmonyOS_Sans_SC_Black.ttf",
    "Saira-Regular.ttf",
    "Saira-Medium.ttf",
    "Saira-SemiBold.ttf",
    "Saira-Bold.ttf",
    "Saira-SemiExpandedBold.ttf",
    "Inter-Regular.ttf",
    "Inter-Medium.ttf",
    "Inter-SemiBold.ttf",
    "Inter-Bold.ttf",
    "JetBrainsMono-Regular.ttf",
];

fn main() {
    println!("cargo:rerun-if-env-changed=INTERCONN_FONTS_DIR");
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"),
    );
    let fonts_dir = std::env::var_os("INTERCONN_FONTS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("../target/fonts"));
    let fonts_dir = fonts_dir.canonicalize().unwrap_or(fonts_dir);

    for &name in REQUIRED_FONTS {
        let path = fonts_dir.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        if !path.is_file() {
            panic!(
                "Missing required UI font {} in {}. Run `python3 cli.py fetch-assets` or `python3 cli.py windows-release` to download SHA-256-verified fonts.",
                name,
                fonts_dir.display()
            );
        }
    }

    println!("cargo:rustc-env=INTERCONN_FONTS_DIR={}", fonts_dir.display());
}
