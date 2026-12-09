//! 2.7.17: derive the web frontend version from `apps/web/package.json` at
//! build time so the API binary cannot drift from the frontend (ANR2 refused
//! 2.7.16 because API_VERSION / PLATFORM_VERSION were hardcoded in the
//! sources; this build script closes the mirror hole on the frontend side).

use std::{env, fs, path::PathBuf};

include!("src/docs_manifest.rs");

fn main() {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let web_package_json = manifest_dir
        .parent()
        .expect("apps/")
        .parent()
        .expect("OIRAN/")
        .join("apps/web/package.json");
    println!("cargo:rerun-if-changed={}", web_package_json.display());
    let text = fs::read_to_string(&web_package_json).unwrap_or_else(|error| {
        panic!(
            "apps/api/build.rs: failed to read {}: {error}",
            web_package_json.display()
        )
    });
    // Minimal scan: `"version":"<value>"` in the top-level object. Avoids
    // pulling serde as a build dependency.
    let needle = "\"version\"";
    let start = text
        .find(needle)
        .unwrap_or_else(|| panic!("apps/web/package.json: no \"version\" key"));
    let after = &text[start + needle.len()..];
    let colon = after
        .find(':')
        .expect("apps/web/package.json: \"version\" needs :");
    let after = &after[colon + 1..];
    let open = after
        .find('"')
        .expect("apps/web/package.json: \"version\" value open");
    let after = &after[open + 1..];
    let close = after
        .find('"')
        .expect("apps/web/package.json: \"version\" value close");
    let version = &after[..close];
    assert!(
        !version.is_empty() && version.chars().all(|c| c.is_ascii() && c != '\n'),
        "apps/web/package.json: version must be a non-empty ASCII string"
    );
    println!("cargo:rustc-env=OIRAN_WEB_FRONTEND_VERSION={version}");
    embed_polaris_docs(&manifest_dir);
}

/// 2.63.3 — embarque `OIRAN/docs/polaris/*.md` dans l'Analyzer, dans l'ordre
/// de `sommaire.txt`. Un fichier sans entrée au sommaire (ou une entrée sans
/// fichier) arrête la compilation.
fn embed_polaris_docs(manifest_dir: &std::path::Path) {
    let docs = manifest_dir
        .parent()
        .expect("apps/")
        .parent()
        .expect("OIRAN/")
        .join("docs/polaris");
    println!("cargo:rerun-if-changed={}", docs.display());
    let sommaire_path = docs.join("sommaire.txt");
    println!("cargo:rerun-if-changed={}", sommaire_path.display());
    let sommaire = fs::read_to_string(&sommaire_path)
        .unwrap_or_else(|error| panic!("{}: {error}", sommaire_path.display()));
    let mut files: Vec<String> = fs::read_dir(&docs)
        .unwrap_or_else(|error| panic!("{}: {error}", docs.display()))
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".md"))
        .collect();
    files.sort();
    let pages = docs_manifest(&sommaire, &files).unwrap_or_else(|error| panic!("POLARIS docs: {error}"));
    let mut generated = String::from("/// Généré par build.rs (2.63.3) : (slug, titre, Markdown).\npub(crate) const POLARIS_DOC_PAGES: &[(&str, &str, &str)] = &[\n");
    for (slug, title) in &pages {
        let path = docs.join(format!("{slug}.md"));
        println!("cargo:rerun-if-changed={}", path.display());
        generated.push_str(&format!("    ({slug:?}, {title:?}, include_str!({:?})),\n", path.display().to_string()));
    }
    generated.push_str("];\n");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("polaris_docs.rs");
    fs::write(&out, generated).unwrap_or_else(|error| panic!("{}: {error}", out.display()));
}
