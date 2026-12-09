// 2.63.3 (cœur OIRAN-POLARIS #14 7566221809, 7566279171) — sommaire de la
// documentation `OIRAN/docs/polaris/`. Partagé par `build.rs` (`include!`),
// qui fait ÉCHOUER la compilation si un fichier `.md` n'a pas d'entrée au
// sommaire (ou l'inverse), et par les tests de l'API. Sans dépendance.

/// Lit `sommaire.txt` (`<slug>\t<titre>` par ligne, `#` = commentaire) et
/// la liste des fichiers `.md` du répertoire ; rend les pages dans l'ordre
/// du sommaire, ou l'erreur qui doit arrêter la compilation.
pub fn docs_manifest(sommaire: &str, markdown_files: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut pages: Vec<(String, String)> = Vec::new();
    for (number, line) in sommaire.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (slug, title) = line
            .split_once('\t')
            .ok_or_else(|| format!("sommaire.txt line {}: expected <slug>\\t<title>", number + 1))?;
        if slug.is_empty()
            || !slug.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(format!("sommaire.txt line {}: invalid slug {slug:?}", number + 1));
        }
        if title.trim().is_empty() {
            return Err(format!("sommaire.txt line {}: empty title", number + 1));
        }
        if pages.iter().any(|(known, _)| known == slug) {
            return Err(format!("sommaire.txt: duplicate slug {slug:?}"));
        }
        pages.push((slug.to_owned(), title.trim().to_owned()));
    }
    for file in markdown_files {
        let slug = file.strip_suffix(".md").unwrap_or(file);
        if !pages.iter().any(|(known, _)| known == slug) {
            return Err(format!("docs/polaris/{file} has no entry in sommaire.txt"));
        }
    }
    for (slug, _) in &pages {
        if !markdown_files.iter().any(|file| file == &format!("{slug}.md")) {
            return Err(format!("sommaire.txt lists {slug:?} but docs/polaris/{slug}.md is missing"));
        }
    }
    Ok(pages)
}
