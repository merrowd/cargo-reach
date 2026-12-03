//! Deriving vulnerable function paths from fix diffs.
//!
//! Most advisories name no functions, so [`crate::verdict`] can only say
//! the crate is used, never which function is vulnerable. When the fix
//! for an advisory is available as a diff, the functions it changes are
//! the vulnerable ones. This module finds them two ways:
//!
//! * Locally, by comparing the vulnerable source tree against the
//!   patched one, when both are on disk in the registry. The comparison
//!   is done on parsed functions, so reformatting alone blames nothing.
//! * By fetching the fix commit's patch from GitHub, when the user opts
//!   in with `--fetch-fix-diffs`. Off by default: audits stay offline
//!   unless the user asks for network.
//!
//! When both are available, the fix-commit patch wins: it changes only
//! what the fix itself touches, while a release-to-release diff also
//! blames every unrelated change that shipped in the same release.
//! The local diff stays as the fallback when there is no fix commit,
//! the fetch fails, or the patch names no function in the vulnerable
//! tree.
//!
//! Nothing here guesses: a diff that does not clearly identify a changed
//! function yields nothing, and a derived path is only used when the
//! function actually exists in the vulnerable source tree.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use semver::Version;
use walkdir::WalkDir;

use crate::Advisory;

/// Largest fix patch accepted from the network, in bytes. A patch is
/// text; anything bigger is not a fix commit.
const PATCH_SIZE_LIMIT: u64 = 1_000_000;

/// Time allowed for one fix-patch fetch before giving up.
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Parse a unified diff and return the paths of Rust functions whose
/// bodies changed, e.g. `zstd::dict::from_continuous`.
///
/// Only hunks in `.rs` files under a `src/` directory count. A hunk
/// blames the function its changed lines sit in, identified from the
/// hunk header's function context or from a `fn` definition line in the
/// hunk itself. A hunk that names no function yields nothing rather
/// than a guess, and so does a diff that is not a diff at all.
pub fn changed_functions(diff: &str, crate_name: &str) -> Vec<String> {
    let crate_name = crate_name.replace('-', "_");
    let mut found: Vec<String> = Vec::new();
    let mut old_path: Option<String> = None;
    let mut module_path: Option<Vec<String>> = None;
    let mut current_fn: Option<String> = None;
    let mut current_impl: Option<String> = None;

    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            old_path = None;
            module_path = None;
            current_fn = None;
            current_impl = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            old_path = Some(rest.trim().to_owned());
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            let path = rest.trim();
            let chosen = if path == "/dev/null" {
                old_path.clone()
            } else {
                Some(path.to_owned())
            };
            module_path = chosen.and_then(|p| module_path_for_file(&p));
            current_fn = None;
            current_impl = None;
            continue;
        }
        if line.starts_with("@@ ") {
            current_fn = None;
            current_impl = None;
            if let Some(context) = hunk_context(line) {
                if let Some(name) = fn_def_name(context) {
                    current_fn = Some(name);
                } else if let Some(ty) = impl_type_name(context) {
                    current_impl = Some(ty);
                }
            }
            continue;
        }
        let Some(modules) = &module_path else {
            continue;
        };
        let (changed, content) = match line.chars().next() {
            Some(' ') => (false, &line[1..]),
            Some('+') | Some('-') => (true, &line[1..]),
            // An empty line is a context line for an empty line.
            None => (false, ""),
            // `\ No newline at end of file` and anything else.
            Some(_) => continue,
        };
        if let Some(name) = fn_def_name(content) {
            if !content.starts_with(|c: char| c.is_whitespace()) {
                // A definition at column zero is a top-level item, not
                // a method: an impl block seen earlier has ended.
                current_impl = None;
            }
            current_fn = Some(name.clone());
            if changed {
                blame(&mut found, &crate_name, modules, &current_impl, &name);
            }
            continue;
        }
        if let Some(ty) = impl_type_name(content) {
            current_impl = Some(ty);
            continue;
        }
        if changed {
            if let Some(name) = &current_fn {
                blame(&mut found, &crate_name, modules, &current_impl, name);
            }
        }
    }

    found.sort();
    found.dedup();
    found
}

fn blame(
    found: &mut Vec<String>,
    crate_name: &str,
    modules: &[String],
    impl_type: &Option<String>,
    fn_name: &str,
) {
    let mut parts: Vec<&str> = vec![crate_name];
    parts.extend(modules.iter().map(String::as_str));
    if let Some(ty) = impl_type {
        parts.push(ty);
    }
    parts.push(fn_name);
    let path = parts.join("::");
    if !found.contains(&path) {
        found.push(path);
    }
}

/// The `@@ -a,b +c,d @@ <context>` trailing context of a hunk header,
/// when present.
fn hunk_context(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("@@ ")?;
    let context = rest.split_once(" @@ ")?.1;
    if context.is_empty() {
        None
    } else {
        Some(context)
    }
}

/// Module path for a file path from a diff, e.g. `src/stream/mod.rs`
/// in any repo layout gives `["stream"]`. Files outside a `src/`
/// directory, and test/example/benchmark sources, have no place in the
/// library graph and return `None`.
fn module_path_for_file(path: &str) -> Option<Vec<String>> {
    if !path.ends_with(".rs") {
        return None;
    }
    let path = path
        .strip_prefix("a/")
        .or_else(|| path.strip_prefix("b/"))
        .unwrap_or(path);
    let parts: Vec<&str> = path.split('/').collect();
    let src = parts.iter().rposition(|p| *p == "src")?;
    module_path_from_rel(&parts[src + 1..])
}

/// Module path for path components below `src/`, e.g.
/// `["dict.rs"]` gives `["dict"]`, `["stream", "mod.rs"]` gives
/// `["stream"]`.
fn module_path_from_rel(rel: &[&str]) -> Option<Vec<String>> {
    if rel.is_empty() || matches!(rel[0], "bin" | "examples" | "tests" | "benches") {
        return None;
    }
    let mut modules: Vec<String> = rel[..rel.len() - 1].iter().map(|s| s.to_string()).collect();
    let stem = rel[rel.len() - 1].strip_suffix(".rs")?;
    match stem {
        "lib" | "main" | "mod" => {}
        name => modules.push(name.to_string()),
    }
    if modules.first().is_some_and(|m| m == "tests") {
        return None;
    }
    Some(modules)
}

/// The name in a `fn` definition line, e.g. `pub async fn foo(` gives
/// `foo`. Anything that is not a definition, such as a call or a use of
/// `fn` as a type, gives `None`.
fn fn_def_name(line: &str) -> Option<String> {
    let mut rest = line.trim_start();
    loop {
        if rest.starts_with("pub") {
            let after = &rest[3..];
            if after.is_empty() || after.starts_with(|c: char| c.is_whitespace() || c == '(') {
                rest = after.trim_start();
                if let Some(inner) = rest.strip_prefix('(') {
                    rest = inner.split_once(')')?.1.trim_start();
                }
                continue;
            }
        }
        if let Some(r) = strip_prefix_word(rest, "async")
            .or_else(|| strip_prefix_word(rest, "unsafe"))
            .or_else(|| strip_prefix_word(rest, "const"))
            .or_else(|| strip_prefix_word(rest, "default"))
        {
            rest = r.trim_start();
            continue;
        }
        if let Some(r) = strip_prefix_word(rest, "extern") {
            rest = r.trim_start();
            if let Some(inner) = rest.strip_prefix('"') {
                rest = inner.split_once('"')?.1.trim_start();
            }
            continue;
        }
        break;
    }
    let rest = strip_prefix_word(rest, "fn")?.trim_start();
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    let after = rest[name.len()..].trim_start();
    if after.starts_with('(') || after.starts_with('<') {
        Some(name)
    } else {
        None
    }
}

/// `rest` with `word` removed, when `word` appears as a whole word at
/// the start.
fn strip_prefix_word<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(word)?;
    match rest.chars().next() {
        None => Some(rest),
        Some(c) if c.is_whitespace() => Some(rest),
        _ => None,
    }
}

/// The type in an `impl` line, e.g. `impl Foo {` gives `Foo` and
/// `impl Trait for Foo<T> {` gives `Foo`. `None` when the line is not
/// an impl block.
fn impl_type_name(line: &str) -> Option<String> {
    let mut rest = strip_prefix_word(line.trim_start(), "impl")?.trim_start();
    if rest.starts_with('<') {
        rest = skip_balanced_angle(rest)?.trim_start();
    }
    let target = match rest.split_once(" for ") {
        Some((_, ty)) => ty,
        None => rest,
    };
    let token = target.split(['{', ' ', '\t']).next()?.trim();
    let token = token.trim_start_matches(['&', '*', '(']);
    let last = token.rsplit("::").next()?;
    let name = last.split('<').next()?;
    if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    Some(name.to_string())
}

/// `s` with a balanced `<...>` prefix removed, when it starts with one.
fn skip_balanced_angle(s: &str) -> Option<&str> {
    let mut depth = 0;
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[i + 1..]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Every function defined in the crate source at `src_dir`, as
/// (full path, token text) pairs. The token text is the function as
/// parsed, so whitespace and comment changes do not count as changes.
fn collect_functions(src_dir: &Path, crate_name: &str) -> Vec<(String, String)> {
    let crate_name = crate_name.replace('-', "_");
    let src = src_dir.join("src");
    let mut out = Vec::new();
    for entry in WalkDir::new(&src).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let Ok(rel) = path.strip_prefix(&src) else {
            continue;
        };
        let components: Vec<&str> = rel
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .collect();
        let Some(modules) = module_path_from_rel(&components) else {
            continue;
        };
        let Some(fns) = functions_in_file(path, &crate_name, &modules) else {
            continue;
        };
        out.extend(fns);
    }
    out.sort();
    out.dedup();
    out
}

/// The functions in one source file, or `None` when the file cannot be
/// read or parsed.
fn functions_in_file(
    path: &Path,
    crate_name: &str,
    modules: &[String],
) -> Option<Vec<(String, String)>> {
    let text = std::fs::read_to_string(path).ok()?;
    let file = syn::parse_file(&text).ok()?;
    let mut out = Vec::new();
    collect_items(&file.items, crate_name, modules, None, &mut out);
    Some(out)
}

fn collect_items(
    items: &[syn::Item],
    crate_name: &str,
    modules: &[String],
    impl_type: Option<&str>,
    out: &mut Vec<(String, String)>,
) {
    for item in items {
        match item {
            syn::Item::Mod(item_mod) => {
                // A test module never ships in the library, so a
                // function inside one cannot be reached from a
                // dependent crate and must not be blamed as vulnerable.
                // Only an exact #[cfg(test)] counts: a feature named
                // "test" still ships its code.
                if has_cfg_test(&item_mod.attrs) {
                    continue;
                }
                if let Some((_, inner)) = &item_mod.content {
                    let mut child = modules.to_vec();
                    child.push(item_mod.ident.to_string());
                    collect_items(inner, crate_name, &child, None, out);
                }
            }
            syn::Item::Fn(item_fn) => {
                if has_test_attr(&item_fn.attrs) {
                    continue;
                }
                let path = fn_path(
                    crate_name,
                    modules,
                    impl_type,
                    &item_fn.sig.ident.to_string(),
                );
                out.push((path.clone(), quote::quote!(#item_fn).to_string()));
                collect_block_fns(&item_fn.block, &path, out);
            }
            syn::Item::Impl(item_impl) => {
                if has_cfg_test(&item_impl.attrs) {
                    continue;
                }
                let ty = type_last_segment(&item_impl.self_ty);
                for impl_item in &item_impl.items {
                    if let syn::ImplItem::Fn(method) = impl_item {
                        let path = fn_path(
                            crate_name,
                            modules,
                            ty.as_deref(),
                            &method.sig.ident.to_string(),
                        );
                        out.push((path.clone(), quote::quote!(#method).to_string()));
                        collect_block_fns(&method.block, &path, out);
                    }
                }
            }
            syn::Item::Trait(item_trait) => {
                if has_cfg_test(&item_trait.attrs) {
                    continue;
                }
                let trait_name = item_trait.ident.to_string();
                for trait_item in &item_trait.items {
                    if let syn::TraitItem::Fn(method) = trait_item {
                        if let Some(block) = &method.default {
                            let path = fn_path(
                                crate_name,
                                modules,
                                Some(&trait_name),
                                &method.sig.ident.to_string(),
                            );
                            out.push((path.clone(), quote::quote!(#method).to_string()));
                            collect_block_fns(block, &path, out);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Functions nested inside another function's body. Their path is the
/// enclosing path plus their name, matching the call graph.
fn collect_block_fns(block: &syn::Block, parent_path: &str, out: &mut Vec<(String, String)>) {
    for stmt in &block.stmts {
        if let syn::Stmt::Item(syn::Item::Fn(nested)) = stmt {
            let path = format!("{parent_path}::{}", nested.sig.ident);
            out.push((path.clone(), quote::quote!(#nested).to_string()));
            collect_block_fns(&nested.block, &path, out);
        }
    }
}

/// Whether `attrs` carry exactly `#[cfg(test)]`. The token stream
/// of `#[cfg(test)]` is just `test`; anything else, like
/// `#[cfg(feature = "test")]`, still ships its code.
fn has_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .meta
                .require_list()
                .map(|list| list.tokens.to_string().trim() == "test")
                .unwrap_or(false)
    })
}

/// Whether `attrs` carry a plain `#[test]` marker. Such a function
/// only exists in test builds.
fn has_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| attr.path().is_ident("test"))
}

fn fn_path(crate_name: &str, modules: &[String], impl_type: Option<&str>, name: &str) -> String {
    let mut parts: Vec<&str> = vec![crate_name];
    parts.extend(modules.iter().map(String::as_str));
    if let Some(ty) = impl_type {
        parts.push(ty);
    }
    parts.push(name);
    parts.join("::")
}

/// Last segment of a path type, through references: `&SmallVec` gives
/// `SmallVec`.
fn type_last_segment(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(type_path) => type_path.path.segments.last().map(|s| s.ident.to_string()),
        syn::Type::Reference(type_ref) => type_last_segment(&type_ref.elem),
        _ => None,
    }
}

/// The set of function paths defined in the crate source at `src_dir`.
/// A derived path is only trusted when it is in this set.
pub fn crate_function_paths(src_dir: &Path, crate_name: &str) -> HashSet<String> {
    collect_functions(src_dir, crate_name)
        .into_iter()
        .map(|(path, _)| path)
        .collect()
}

/// Functions present in the vulnerable tree whose parsed form differs
/// in the patched tree, or which the patched tree no longer has. A file
/// that fails to parse in either tree is skipped whole: a parse failure
/// must not blame every function in the file.
fn changed_between(old_dir: &Path, new_dir: &Path, crate_name: &str) -> Vec<String> {
    let crate_name = crate_name.replace('-', "_");
    let old_src = old_dir.join("src");
    let new_src = new_dir.join("src");
    let mut changed = Vec::new();
    for entry in WalkDir::new(&old_src).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let Ok(rel) = path.strip_prefix(&old_src) else {
            continue;
        };
        let components: Vec<&str> = rel
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .collect();
        let Some(modules) = module_path_from_rel(&components) else {
            continue;
        };
        let new_path = new_src.join(rel);
        // Most files in a patch release are untouched, and identical
        // bytes mean identical functions, so only parse files that
        // actually differ. This is what keeps derivation fast on
        // crates with hundreds of files.
        if new_path.is_file()
            && std::fs::read(path).ok().as_deref() == std::fs::read(&new_path).ok().as_deref()
        {
            continue;
        }
        let Some(old_fns) = functions_in_file(path, &crate_name, &modules) else {
            continue;
        };
        let new_fns: HashMap<String, String> = if new_path.is_file() {
            match functions_in_file(&new_path, &crate_name, &modules) {
                Some(fns) => fns.into_iter().collect(),
                // The patched file does not parse: blame nothing in it.
                None => continue,
            }
        } else {
            // The file was deleted by the fix: everything in it changed.
            HashMap::new()
        };
        for (path, tokens) in old_fns {
            if new_fns.get(&path).is_none_or(|new| new != &tokens) {
                changed.push(path);
            }
        }
    }
    changed.sort();
    changed.dedup();
    changed
}

/// Finds fix diffs for advisories with no function data.
pub struct DiffDeriver {
    /// (crate name, version, source dir) for every resolved
    /// non-workspace package.
    sources: Vec<(String, Version, PathBuf)>,
    /// Whether to fetch fix-commit patches from GitHub when no local
    /// diff is available.
    fetch_fix_diffs: bool,
    /// Functions defined in each vulnerable source tree, by
    /// (crate, version). Several advisories for the same crate share
    /// one parse instead of re-reading the whole tree each time.
    fn_paths: RefCell<HashMap<(String, Version), HashSet<String>>>,
    /// Functions changed between a vulnerable tree and a patched one,
    /// by (crate, vulnerable version, patched dir).
    changed: RefCell<HashMap<(String, Version, PathBuf), Vec<String>>>,
}

impl DiffDeriver {
    /// Build from explicit (crate name, version, source dir) triples.
    /// Production callers use [`DiffDeriver::from_metadata`].
    pub fn new(sources: Vec<(String, Version, PathBuf)>, fetch_fix_diffs: bool) -> Self {
        DiffDeriver {
            sources,
            fetch_fix_diffs,
            fn_paths: RefCell::new(HashMap::new()),
            changed: RefCell::new(HashMap::new()),
        }
    }

    /// Build from `cargo metadata`: every non-workspace package's
    /// source dir, so the vulnerable tree and any patched tree on disk
    /// can be found without network.
    pub fn from_metadata(metadata: &cargo_metadata::Metadata, fetch_fix_diffs: bool) -> Self {
        let members: HashSet<&cargo_metadata::PackageId> =
            metadata.workspace_members.iter().collect();
        let sources = metadata
            .packages
            .iter()
            .filter(|p| !members.contains(&p.id))
            .filter_map(|p| {
                let dir = p.manifest_path.parent()?.as_std_path().to_path_buf();
                Some((p.name.clone(), p.version.clone(), dir))
            })
            .collect();
        DiffDeriver::new(sources, fetch_fix_diffs)
    }

    /// No sources and no fetching: derivation always yields nothing.
    pub fn empty() -> Self {
        DiffDeriver {
            sources: Vec::new(),
            fetch_fix_diffs: false,
            fn_paths: RefCell::new(HashMap::new()),
            changed: RefCell::new(HashMap::new()),
        }
    }

    /// Derive vulnerable function paths for an advisory with no
    /// function data, at the resolved `version`. Empty when nothing
    /// could be derived; never a guess. When fetching is on, the fix
    /// commit's patch is tried first and the local release-to-release
    /// diff is only the fallback; with fetching off, only the local
    /// diff is used.
    pub fn derive(&self, advisory: &Advisory, version: &Version) -> Vec<String> {
        let Some(vuln_dir) = self.source_dir(&advisory.crate_name, version) else {
            return Vec::new();
        };
        let fetched = if self.fetch_fix_diffs {
            fetch_fix_patch(&advisory.references)
        } else {
            None
        };
        self.derive_with_patch(advisory, version, vuln_dir, fetched.as_deref())
    }

    /// Derive with an already-fetched fix-commit patch, or `None` when
    /// no patch was fetched. Kept separate from [`DiffDeriver::derive`]
    /// so the preference order is testable without network: a patch
    /// that names a function in the vulnerable tree wins over the
    /// local diff, and anything else falls back to it.
    fn derive_with_patch(
        &self,
        advisory: &Advisory,
        version: &Version,
        vuln_dir: &Path,
        fetched_patch: Option<&str>,
    ) -> Vec<String> {
        if let Some(patch) = fetched_patch {
            let derived = self.patch_functions(patch, advisory, version, vuln_dir);
            if !derived.is_empty() {
                return derived;
            }
        }
        match self.patched_dir(advisory, vuln_dir) {
            Some(patched_dir) => {
                self.changed_cached(vuln_dir, &patched_dir, &advisory.crate_name, version)
            }
            None => Vec::new(),
        }
    }

    /// The functions a fix-commit patch changes that actually exist in
    /// the vulnerable tree. A fetched patch can name functions the
    /// vulnerable tree does not have: added test functions, or
    /// functions from another crate in the same repo.
    fn patch_functions(
        &self,
        patch: &str,
        advisory: &Advisory,
        version: &Version,
        vuln_dir: &Path,
    ) -> Vec<String> {
        let candidates = changed_functions(patch, &advisory.crate_name);
        if candidates.is_empty() {
            return Vec::new();
        }
        let real = self.fn_paths_cached(vuln_dir, &advisory.crate_name, version);
        let mut derived: Vec<String> = candidates
            .into_iter()
            .filter(|path| real.contains(path))
            .collect();
        derived.sort();
        derived.dedup();
        derived
    }

    /// `changed_between` for one (crate, vulnerable version, patched
    /// dir), cached: several advisories for the same crate usually
    /// share the same pair of trees.
    fn changed_cached(
        &self,
        vuln_dir: &Path,
        patched_dir: &Path,
        crate_name: &str,
        version: &Version,
    ) -> Vec<String> {
        let key = (
            crate_name.to_owned(),
            version.clone(),
            patched_dir.to_path_buf(),
        );
        if let Some(cached) = self.changed.borrow().get(&key) {
            return cached.clone();
        }
        let changed = changed_between(vuln_dir, patched_dir, crate_name);
        self.changed.borrow_mut().insert(key, changed.clone());
        changed
    }

    /// The function paths in one vulnerable source tree, cached by
    /// (crate, version).
    fn fn_paths_cached(
        &self,
        vuln_dir: &Path,
        crate_name: &str,
        version: &Version,
    ) -> HashSet<String> {
        let key = (crate_name.to_owned(), version.clone());
        if let Some(cached) = self.fn_paths.borrow().get(&key) {
            return cached.clone();
        }
        let paths = crate_function_paths(vuln_dir, crate_name);
        self.fn_paths.borrow_mut().insert(key, paths.clone());
        paths
    }

    fn source_dir(&self, crate_name: &str, version: &Version) -> Option<&Path> {
        self.sources
            .iter()
            .find(|(name, v, _)| name == crate_name && v == version)
            .map(|(_, _, dir)| dir.as_path())
    }

    /// Source dir of the lowest resolved version matching a patched
    /// requirement, when one is on disk. The resolved packages are
    /// checked first; then the registry cache next to the vulnerable
    /// source is scanned, since the patched version may be cached by
    /// another project even when this workspace does not resolve it.
    fn patched_dir(&self, advisory: &Advisory, vuln_dir: &Path) -> Option<PathBuf> {
        let mut candidates: Vec<(&Version, &Path)> = self
            .sources
            .iter()
            .filter(|(name, v, _)| {
                name == &advisory.crate_name && advisory.patched.iter().any(|req| req.matches(v))
            })
            .map(|(_, v, dir)| (v, dir.as_path()))
            .collect();
        candidates.sort_by(|a, b| a.0.cmp(b.0));
        if let Some((_, dir)) = candidates.into_iter().next() {
            return Some(dir.to_path_buf());
        }
        let parent = vuln_dir.parent()?;
        let prefix = format!("{}-", advisory.crate_name);
        let mut cached: Vec<(Version, PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(parent).ok()?.filter_map(|e| e.ok()) {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(rest) = name.strip_prefix(&prefix) else {
                continue;
            };
            let Ok(version) = Version::parse(rest) else {
                continue;
            };
            if advisory.patched.iter().any(|req| req.matches(&version)) {
                cached.push((version, entry.path()));
            }
        }
        cached.sort_by(|a, b| a.0.cmp(&b.0));
        cached.into_iter().next().map(|(_, dir)| dir)
    }
}

/// The fix-commit URL in an advisory reference, when the reference
/// points at a GitHub commit. Pull request and issue links are not fix
/// commits and give `None`.
fn fix_commit_url(reference: &str) -> Option<String> {
    let rest = reference.strip_prefix("https://github.com/")?;
    let mut parts = rest.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next()? != "commit" {
        return None;
    }
    let sha = parts.next()?;
    if !(7..=40).contains(&sha.len()) || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("https://github.com/{owner}/{repo}/commit/{sha}"))
}

/// Fetch the fix commit's patch for the first commit URL in
/// `references`. Any failure, a non-200 response, or an over-large
/// body gives `None`: the caller falls back to Unknown.
fn fetch_fix_patch(references: &[String]) -> Option<String> {
    let url = references.iter().find_map(|r| fix_commit_url(r))?;
    // Trust the OS root store, not just the Mozilla bundle: a user
    // behind a corporate proxy has its CA installed there.
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let mut response = ureq::get(format!("{url}.patch"))
        .config()
        .timeout_global(Some(FETCH_TIMEOUT))
        .tls_config(tls)
        .build()
        .call()
        .ok()?;
    if response.status().as_u16() != 200 {
        return None;
    }
    response
        .body_mut()
        .with_config()
        .limit(PATCH_SIZE_LIMIT)
        .read_to_string()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const PATCH: &str = r#"diff --git a/src/dict.rs b/src/dict.rs
index 0f5ef69c..ab940645 100644
--- a/src/dict.rs
+++ b/src/dict.rs
@@ -187,7 +187,12 @@ pub fn from_continuous(
     use crate::map_error_code;
 
     // Complain if the lengths don't add up to the entire data.
-    if sample_sizes.iter().sum::<usize>() != sample_data.len() {
+    // Add them with overflow detection: a wrapping sum would accept sizes
+    // reaching far outside of `sample_data`.
+    let total_size = sample_sizes
+        .iter()
+        .try_fold(0usize, |total, &size| total.checked_add(size));
+    if total_size != Some(sample_data.len()) {
         return Err(io::Error::new(
             io::ErrorKind::Other,
             "sample sizes don't add up".to_string(),
"#;

    #[test]
    fn hunk_header_names_the_changed_fn() {
        assert_eq!(
            changed_functions(PATCH, "zstd"),
            ["zstd::dict::from_continuous"]
        );
    }

    #[test]
    fn unchanged_fn_is_not_blamed() {
        let diff = r#"diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -10,7 +10,7 @@ pub fn changed(
     let x = 1;
-    let y = 2;
+    let y = 3;
     x + y
 }
 
@@ -40,3 +40,3 @@ pub fn untouched(
     let x = 1;
     let y = 2;
     x + y
 }
"#;
        // The second hunk has no changed lines, so only the first
        // function's hunk blames anything.
        assert_eq!(changed_functions(diff, "demo"), ["demo::changed"]);
    }

    #[test]
    fn fn_definition_lines_blame_and_impl_methods_get_full_paths() {
        let diff = r#"diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,5 +1,6 @@ impl Guard {
     pub fn check(&self, n: usize) -> bool {
-        n <= self.limit
+        n < self.limit
     }
 }
+pub fn added() {}
"#;
        assert_eq!(
            changed_functions(diff, "demo"),
            ["demo::Guard::check", "demo::added"]
        );
    }

    #[test]
    fn no_fn_diff_yields_nothing() {
        // A change to a top-level item, with no function in scope.
        let diff = r#"diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
-use std::io;
+use std::fmt;
 
 pub mod dict;
"#;
        assert!(changed_functions(diff, "demo").is_empty());

        // A hunk header naming a module, not a function.
        let diff = r#"diff --git a/src/dict.rs b/src/dict.rs
--- a/src/dict.rs
+++ b/src/dict.rs
@@ -366,4 +371,12 @@ mod tests {
 "#;
        assert!(changed_functions(diff, "demo").is_empty());
    }

    #[test]
    fn unreadable_diff_yields_nothing() {
        assert!(changed_functions("", "demo").is_empty());
        assert!(changed_functions("not a diff at all\njust prose\n", "demo").is_empty());
        assert!(changed_functions(
            "Binary files a/src/lib.rs and b/src/lib.rs differ\n",
            "demo"
        )
        .is_empty());
    }

    #[test]
    fn real_fix_patch_parses() {
        let patch = include_str!("../tests/fixtures/zstd-fix.patch");
        let found = changed_functions(patch, "zstd");
        // The real fix: from_continuous in the zstd crate. The added
        // test functions and the zstd-safe crate's train_from_buffer
        // are in the raw parse; the vulnerable-source filter in
        // derive() drops them.
        assert!(found.contains(&"zstd::dict::from_continuous".to_owned()));
        assert!(found.contains(&"zstd::train_from_buffer".to_owned()));
    }

    fn fixture_tree(name: &str) -> PathBuf {
        PathBuf::from("tests/fixtures").join(name)
    }

    fn demo_advisory() -> Advisory {
        use semver::VersionReq;
        Advisory {
            id: "RUSTSEC-2000-0001".to_owned(),
            crate_name: "demo".to_owned(),
            title: "Test advisory".to_owned(),
            patched: vec![VersionReq::parse(">= 0.2.0").unwrap()],
            unaffected: Vec::new(),
            affected_functions: Vec::new(),
            aliases: Vec::new(),
            references: Vec::new(),
            severity: None,
        }
    }

    #[test]
    fn fix_commit_patch_beats_local_diff() {
        // The local release-to-release diff changes two functions,
        // but the fix-commit patch only touches from_continuous: the
        // tighter signal wins, Guard::check is not blamed.
        let deriver = DiffDeriver::new(
            vec![
                (
                    "demo".to_owned(),
                    Version::parse("0.1.0").unwrap(),
                    fixture_tree("diff-crate-vuln"),
                ),
                (
                    "demo".to_owned(),
                    Version::parse("0.2.0").unwrap(),
                    fixture_tree("diff-crate-fixed"),
                ),
            ],
            true,
        );
        let derived = deriver.derive_with_patch(
            &demo_advisory(),
            &Version::parse("0.1.0").unwrap(),
            fixture_tree("diff-crate-vuln").as_path(),
            Some(PATCH),
        );
        assert_eq!(derived, ["demo::dict::from_continuous"]);
    }

    #[test]
    fn fetched_patch_without_a_match_falls_back_to_local_diff() {
        // A patch that names no function in the vulnerable tree is not
        // a derivation at all, so the local diff is used instead.
        let patch = r#"diff --git a/src/other.rs b/src/other.rs
--- a/src/other.rs
+++ b/src/other.rs
@@ -1,3 +1,3 @@ pub fn missing(
-    let x = 1;
+    let x = 2;
"#;
        let deriver = DiffDeriver::new(
            vec![
                (
                    "demo".to_owned(),
                    Version::parse("0.1.0").unwrap(),
                    fixture_tree("diff-crate-vuln"),
                ),
                (
                    "demo".to_owned(),
                    Version::parse("0.2.0").unwrap(),
                    fixture_tree("diff-crate-fixed"),
                ),
            ],
            true,
        );
        let derived = deriver.derive_with_patch(
            &demo_advisory(),
            &Version::parse("0.1.0").unwrap(),
            fixture_tree("diff-crate-vuln").as_path(),
            Some(patch),
        );
        assert_eq!(
            derived,
            ["demo::Guard::check", "demo::dict::from_continuous",]
        );
    }

    #[test]
    fn local_diff_derives_changed_fns_only() {
        let deriver = DiffDeriver::new(
            vec![
                (
                    "demo".to_owned(),
                    Version::parse("0.1.0").unwrap(),
                    fixture_tree("diff-crate-vuln"),
                ),
                (
                    "demo".to_owned(),
                    Version::parse("0.2.0").unwrap(),
                    fixture_tree("diff-crate-fixed"),
                ),
            ],
            false,
        );
        let derived = deriver.derive(&demo_advisory(), &Version::parse("0.1.0").unwrap());
        assert_eq!(
            derived,
            ["demo::Guard::check", "demo::dict::from_continuous",]
        );
    }

    #[test]
    fn changed_test_fn_is_not_blamed() {
        // The fixture's test module changed between the two trees, but
        // a #[cfg(test)] function never ships in the library, so it
        // must not be derived as a vulnerable function. The exact
        // assertion in local_diff_derives_changed_fns_only covers the
        // derive path; this covers the filter set too.
        let paths = crate_function_paths(&fixture_tree("diff-crate-vuln"), "demo");
        assert!(!paths.contains("demo::tests::changed_test"));
        let deriver = DiffDeriver::new(
            vec![
                (
                    "demo".to_owned(),
                    Version::parse("0.1.0").unwrap(),
                    fixture_tree("diff-crate-vuln"),
                ),
                (
                    "demo".to_owned(),
                    Version::parse("0.2.0").unwrap(),
                    fixture_tree("diff-crate-fixed"),
                ),
            ],
            false,
        );
        let derived = deriver.derive(&demo_advisory(), &Version::parse("0.1.0").unwrap());
        assert!(!derived.contains(&"demo::tests::changed_test".to_owned()));
    }

    #[test]
    fn derive_twice_agrees() {
        // The per-crate caches must not change what derive returns.
        let deriver = DiffDeriver::new(
            vec![
                (
                    "demo".to_owned(),
                    Version::parse("0.1.0").unwrap(),
                    fixture_tree("diff-crate-vuln"),
                ),
                (
                    "demo".to_owned(),
                    Version::parse("0.2.0").unwrap(),
                    fixture_tree("diff-crate-fixed"),
                ),
            ],
            false,
        );
        let first = deriver.derive(&demo_advisory(), &Version::parse("0.1.0").unwrap());
        let second = deriver.derive(&demo_advisory(), &Version::parse("0.1.0").unwrap());
        assert_eq!(first, second);
    }

    #[test]
    fn derive_yields_nothing_without_sources() {
        let deriver = DiffDeriver::empty();
        assert!(deriver
            .derive(&demo_advisory(), &Version::parse("0.1.0").unwrap())
            .is_empty());
    }

    #[test]
    fn derive_yields_nothing_without_patched_source_and_no_fetch() {
        // Only the vulnerable tree is known, and fetching is off.
        let deriver = DiffDeriver::new(
            vec![(
                "demo".to_owned(),
                Version::parse("0.1.0").unwrap(),
                fixture_tree("diff-crate-vuln"),
            )],
            false,
        );
        assert!(deriver
            .derive(&demo_advisory(), &Version::parse("0.1.0").unwrap())
            .is_empty());
    }

    #[test]
    fn fix_commit_url_accepts_only_github_commits() {
        assert_eq!(
            fix_commit_url(
                "https://github.com/gyscos/zstd-rs/commit/781ea454191dbf178d09c1daf6fc896d15fbaa2f"
            ),
            Some(
                "https://github.com/gyscos/zstd-rs/commit/781ea454191dbf178d09c1daf6fc896d15fbaa2f"
                    .to_owned()
            )
        );
        assert_eq!(
            fix_commit_url("https://github.com/gyscos/zstd-rs/pull/384"),
            None
        );
        assert_eq!(
            fix_commit_url("https://github.com/gyscos/zstd-rs/issues/1"),
            None
        );
        assert_eq!(fix_commit_url("https://example.com/commit/abc1234"), None);
        assert_eq!(
            fix_commit_url("https://github.com/gyscos/zstd-rs/commit/nothex"),
            None
        );
    }

    #[test]
    #[ignore = "needs network: fetches the real fix patch from GitHub"]
    fn fetch_real_fix_patch() {
        let references = vec![
            "https://github.com/gyscos/zstd-rs/commit/781ea454191dbf178d09c1daf6fc896d15fbaa2f"
                .to_owned(),
        ];
        let patch = fetch_fix_patch(&references).expect("fix patch fetches");
        let found = changed_functions(&patch, "zstd");
        assert!(found.contains(&"zstd::dict::from_continuous".to_owned()));
    }
}
