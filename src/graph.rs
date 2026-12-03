//! Call graph construction from a cargo workspace.
//!
//! The graph is built from source with `syn`: every function definition in
//! a workspace member becomes a node keyed by its full path
//! (`crate_name::module::fn_name`), and every call expression becomes an
//! edge from the enclosing function to the callee. Calls that cannot be
//! resolved statically are recorded per function instead of guessed at, so
//! [`CallGraph::query`] can answer `Unknown` rather than lie with
//! `Unreachable` when the edge set may be incomplete.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use cargo_metadata::{MetadataCommand, TargetKind};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, BinOp, Expr, FnArg, Item, ItemFn, Pat, Type, UseTree, Visibility};

/// Whether a function can be reached from the audited crate's entry points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reachability {
    /// Reachable. `chain` is the call path from a root to the target,
    /// most recent call last.
    Reachable { chain: Vec<String> },
    /// The target is in the graph but no path from any root reaches it.
    Unreachable,
    /// Could not be decided: a reachable function has a call that could
    /// not be resolved statically (dynamic dispatch, function pointer,
    /// FFI, unknown callee), so the target may be reachable through it.
    Unknown { reason: String },
}

/// One call site that could not be resolved to a concrete callee.
///
/// `candidate` is the callee name or path as written, when known. It is
/// `None` for calls through a variable or other non-path expression, where
/// the callee could be anything.
#[derive(Debug, Clone)]
struct Unresolved {
    text: String,
    candidate: Option<String>,
}

/// A source location: the file and 1-based line and column of a call
/// site, as reported by `syn` spans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSite {
    pub file: PathBuf,
    pub line: usize,
    pub column: usize,
}

/// One resolved call edge: the callee, and where in the caller's file
/// the call is written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Edge {
    target: String,
    file: PathBuf,
    line: usize,
    column: usize,
}

/// Cached BFS traversal: visited set plus parent map for witness chains.
type BfsResult = (HashSet<String>, HashMap<String, String>);

/// The call graph of a workspace.
#[derive(Debug, Default)]
pub struct CallGraph {
    /// Resolved edges: caller path -> edges (sorted, deduplicated).
    adjacency: HashMap<String, Vec<Edge>>,
    /// Public entry points of workspace members, plus `main`.
    roots: HashSet<String>,
    /// Unresolved call sites per function.
    unresolved: HashMap<String, Vec<Unresolved>>,
    /// The BFS from the roots, computed once and reused by every
    /// query: an audit asks about hundreds of functions, and the
    /// traversal is the same for all of them. The graph is immutable
    /// after building, so the cached traversal stays valid.
    bfs_cache: RefCell<Option<BfsResult>>,
}

impl CallGraph {
    /// Build the call graph for the workspace at `manifest_path`.
    pub fn build(manifest_path: &Path) -> Result<CallGraph> {
        let metadata = MetadataCommand::new()
            .manifest_path(manifest_path)
            .exec()
            .context("cargo metadata failed")?;
        Self::build_with_metadata(&metadata)
    }

    /// Build the call graph from metadata the caller already has, so
    /// an audit runs `cargo metadata` once instead of twice.
    pub fn build_with_metadata(metadata: &cargo_metadata::Metadata) -> Result<CallGraph> {
        let members: HashSet<&cargo_metadata::PackageId> =
            metadata.workspace_members.iter().collect();
        let dep_names: HashSet<String> = metadata
            .packages
            .iter()
            .filter(|p| !members.contains(&p.id))
            .map(|p| p.name.replace('-', "_"))
            .collect();

        let mut collector = Collector::new(dep_names);
        for package in &metadata.packages {
            if !members.contains(&package.id) {
                continue;
            }
            let crate_name = package.name.replace('-', "_");
            for target in &package.targets {
                let is_lib = target.kind.iter().any(|k| {
                    matches!(
                        k,
                        TargetKind::Lib
                            | TargetKind::RLib
                            | TargetKind::DyLib
                            | TargetKind::CDyLib
                            | TargetKind::StaticLib
                            | TargetKind::ProcMacro
                    )
                });
                let is_bin = target.kind.iter().any(|k| matches!(k, TargetKind::Bin));
                if !is_lib && !is_bin {
                    continue;
                }
                collector.collect_target(&crate_name, target.src_path.as_std_path(), is_lib)?;
            }
        }
        Ok(collector.finish())
    }

    /// Decide whether `target` (a full path like `foo::bar::baz`) is
    /// reachable from the roots, returning the shortest witness chain.
    pub fn query(&self, target: &str) -> Reachability {
        let cached = self.bfs_cached();
        let (visited, parent) = &*cached;
        if visited.contains(target) {
            let mut chain = vec![target.to_owned()];
            let mut node = target;
            while let Some(prev) = parent.get(node) {
                chain.push(prev.clone());
                node = prev;
            }
            chain.reverse();
            return Reachability::Reachable { chain };
        }
        if let Some(reason) = self.hidden_by_unresolved(visited, target) {
            return Reachability::Unknown { reason };
        }
        // The target was not reached and no visited function has an
        // unresolved call that could be a call to it. That holds whether
        // or not the target is a node in the graph: a dependency function
        // only becomes a node when workspace code calls it by a resolved
        // path, so a missing node means no such call exists.
        Reachability::Unreachable
    }

    /// Whether any function in `crate_name` is reachable from the roots.
    /// Used for advisories with no affected-function data, where only
    /// crate-level reachability can be decided.
    pub fn crate_reachable(&self, crate_name: &str) -> bool {
        let (visited, _) = self.bfs();
        // Graph nodes use the crate name as written in Rust source,
        // with hyphens as underscores; the advisory name keeps them.
        let crate_name = crate_name.replace('-', "_");
        let prefix = format!("{crate_name}::");
        visited.iter().any(|node| node.starts_with(&prefix))
    }

    /// Where `caller` calls `callee`, if the edge exists. Used to
    /// locate a reachable finding in the audited source.
    pub fn call_site(&self, caller: &str, callee: &str) -> Option<CallSite> {
        self.adjacency
            .get(caller)?
            .iter()
            .find(|e| e.target == callee)
            .map(|edge| CallSite {
                file: edge.file.clone(),
                line: edge.line,
                column: edge.column,
            })
    }

    /// Breadth-first walk from the roots. Returns the visited set and
    /// the parent map used to rebuild witness chains.
    /// The BFS from the roots, computed once and reused by every
    /// query. The traversal does not depend on the target.
    fn bfs_cached(&self) -> std::cell::Ref<'_, BfsResult> {
        if self.bfs_cache.borrow().is_none() {
            let bfs = self.bfs();
            *self.bfs_cache.borrow_mut() = Some(bfs);
        }
        std::cell::Ref::map(self.bfs_cache.borrow(), |cache| {
            cache.as_ref().expect("bfs cache filled above")
        })
    }

    fn bfs(&self) -> (HashSet<String>, HashMap<String, String>) {
        let mut parent: HashMap<String, String> = HashMap::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        let mut roots: Vec<&String> = self.roots.iter().collect();
        roots.sort();
        for root in roots {
            if visited.insert(root.clone()) {
                queue.push_back(root.clone());
            }
        }
        while let Some(current) = queue.pop_front() {
            if let Some(edges) = self.adjacency.get(&current) {
                for edge in edges {
                    let callee = &edge.target;
                    if visited.insert(callee.clone()) {
                        parent.insert(callee.clone(), current.clone());
                        queue.push_back(callee.clone());
                    }
                }
            }
        }
        (visited, parent)
    }

    /// If any visited function has an unresolved call that could be a
    /// call to `target`, the reason why the target may still be
    /// reachable through it.
    fn hidden_by_unresolved(&self, visited: &HashSet<String>, target: &str) -> Option<String> {
        for func in visited {
            if let Some(sites) = self.unresolved.get(func) {
                for site in sites {
                    match &site.candidate {
                        None => {
                            return Some(format!(
                                "{func} calls through a value ({}) that could reach {target}",
                                site.text
                            ));
                        }
                        Some(candidate) => {
                            if candidate_matches(candidate, target) {
                                return Some(format!(
                                    "{func} has an unresolved call to {candidate} that could reach {target}"
                                ));
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Build a graph from one source file, for tests. The source is
    /// treated as the crate root of `crate_name`.
    #[cfg(test)]
    pub(crate) fn from_source(crate_name: &str, source: &str, is_lib: bool) -> CallGraph {
        Self::from_source_deps(crate_name, source, is_lib, &[])
    }

    /// Like `from_source`, but with dependency crate names registered,
    /// so calls into those crates resolve.
    #[cfg(test)]
    pub(crate) fn from_source_deps(
        crate_name: &str,
        source: &str,
        is_lib: bool,
        deps: &[&str],
    ) -> CallGraph {
        let mut collector = Collector::new(deps.iter().map(|d| d.to_string()).collect());
        let file = syn::parse_file(source).expect("test source parses");
        collector
            .collect_items(
                &file.items,
                crate_name,
                Vec::new(),
                &ModuleScope::default(),
                Path::new("src"),
                Path::new("src/lib.rs"),
                is_lib,
                false,
            )
            .expect("test source collects");
        collector.finish()
    }
}

/// A call site as found in source, before resolution. `line` and
/// `column` are the 1-based position of the call expression.
#[derive(Debug, Clone)]
enum RawCall {
    /// `a::b::c()` or `c()`.
    Path {
        segments: Vec<String>,
        text: String,
        line: usize,
        column: usize,
    },
    /// `x.method()` or `self.method()`. `receiver_type` is the last
    /// segment of the receiver's type when known from a binding or
    /// parameter ascription, e.g. `SmallVec` for `let v: SmallVec = ...`.
    Method {
        name: String,
        self_receiver: bool,
        receiver_type: Option<String>,
        line: usize,
        column: usize,
    },
    /// A call through a variable, field, or other non-path expression.
    Other {
        text: String,
        line: usize,
        column: usize,
    },
    /// A call-like identifier found inside a macro invocation's token
    /// stream, e.g. `bar` in `foo! { bar(); }`. The macro may or may
    /// not emit a call to it, so it never resolves to a target; it is
    /// recorded as an unresolved candidate instead, which makes a
    /// query for a matching target `Unknown` rather than `Unreachable`.
    /// `receiver_type` is the last segment of the receiver's type for
    /// a method-shaped call on a local of known type, e.g. `str` for
    /// `title.trim()` where `title: &str`, so a known-pure std method
    /// inside a macro does not taint either.
    Macro {
        text: String,
        candidate: String,
        receiver_type: Option<String>,
        line: usize,
        column: usize,
    },
}

/// Everything recorded about one function definition.
#[derive(Debug, Clone)]
struct FnInfo {
    path: String,
    module_path: Vec<String>,
    scope: ModuleScope,
    impl_type: Option<String>,
    /// Generic type parameter names in scope: the function's own plus
    /// the enclosing impl or trait block's. A parameter named like a
    /// standard library type shadows it, so the std allowlist in
    /// `resolve_call` must not apply to such a name.
    generic_params: HashSet<String>,
    is_pub: bool,
    is_test: bool,
    is_main: bool,
    is_lib: bool,
    /// The source file the function is defined in.
    file: PathBuf,
    calls: Vec<RawCall>,
    has_dyn: bool,
}

/// The `use` items and `extern` declarations in scope in one module.
#[derive(Debug, Clone, Default)]
struct ModuleScope {
    /// Alias -> full path, e.g. `foo` -> `dep_crate::foo`.
    imports: HashMap<String, String>,
    /// Glob import prefixes, e.g. `dep_crate::module`.
    globs: Vec<String>,
    /// Names declared in `extern` blocks in this module.
    extern_fns: HashSet<String>,
}

/// First pass: walk workspace source and record functions and raw calls.
struct Collector {
    dep_names: HashSet<String>,
    fns: Vec<FnInfo>,
    fn_index: HashMap<String, usize>,
    type_names: HashSet<String>,
    visited_files: HashSet<(String, PathBuf)>,
    /// `pub use` re-exports, as written: re-exported full path ->
    /// target path. Chains are followed in `finish`.
    reexports: HashMap<String, String>,
    /// Whether any workspace source defines a custom global allocator
    /// (`#[global_allocator]`). Allocating standard library calls can
    /// only run user code through such an allocator.
    has_custom_allocator: bool,
}

impl Collector {
    fn new(dep_names: HashSet<String>) -> Collector {
        Collector {
            dep_names,
            fns: Vec::new(),
            fn_index: HashMap::new(),
            type_names: HashSet::new(),
            visited_files: HashSet::new(),
            reexports: HashMap::new(),
            has_custom_allocator: false,
        }
    }

    fn collect_target(&mut self, crate_name: &str, src_path: &Path, is_lib: bool) -> Result<()> {
        if !self
            .visited_files
            .insert((crate_name.to_owned(), src_path.to_path_buf()))
        {
            return Ok(());
        }
        let text = std::fs::read_to_string(src_path)
            .with_context(|| format!("cannot read {}", src_path.display()))?;
        let file = syn::parse_file(&text)
            .with_context(|| format!("cannot parse {}", src_path.display()))?;
        let dir = src_path.parent().unwrap_or(Path::new(""));
        self.collect_items(
            &file.items,
            crate_name,
            Vec::new(),
            &ModuleScope::default(),
            dir,
            src_path,
            is_lib,
            false,
        )
    }

    fn collect_file(
        &mut self,
        crate_name: &str,
        path: &Path,
        module_path: Vec<String>,
        is_lib: bool,
        test_only: bool,
    ) -> Result<()> {
        if !self
            .visited_files
            .insert((crate_name.to_owned(), path.to_path_buf()))
        {
            return Ok(());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let file =
            syn::parse_file(&text).with_context(|| format!("cannot parse {}", path.display()))?;
        // Submodules of this file live beside it, unless it is mod.rs.
        let dir = if path.file_name().is_some_and(|n| n == "mod.rs") {
            path.parent().unwrap_or(Path::new("")).to_path_buf()
        } else {
            path.with_extension("")
        };
        self.collect_items(
            &file.items,
            crate_name,
            module_path,
            &ModuleScope::default(),
            &dir,
            path,
            is_lib,
            test_only,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_items(
        &mut self,
        items: &[Item],
        crate_name: &str,
        module_path: Vec<String>,
        scope: &ModuleScope,
        dir: &Path,
        file: &Path,
        is_lib: bool,
        test_only: bool,
    ) -> Result<()> {
        // `use` items apply to the whole module regardless of position,
        // so gather them before analysing any function.
        let mut scope = scope.clone();
        let mut module_full_path = vec![crate_name.to_owned()];
        module_full_path.extend(module_path.iter().cloned());
        for item in items {
            match item {
                Item::Use(item_use) => {
                    let mut prefix = Vec::new();
                    add_use_tree(
                        &item_use.tree,
                        &mut prefix,
                        &mut scope,
                        crate_name,
                        &module_path,
                        matches!(item_use.vis, Visibility::Public(_)),
                        &module_full_path,
                        &mut self.reexports,
                    );
                }
                Item::ForeignMod(foreign) => {
                    for foreign_item in &foreign.items {
                        if let syn::ForeignItem::Fn(f) = foreign_item {
                            scope.extern_fns.insert(f.sig.ident.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        // Functions in this module and their declared return types, so a
        // `let v = make();` binding can be typed from `make`'s signature
        // even when `make` is defined after its caller.
        let fn_returns: HashMap<String, String> = items
            .iter()
            .filter_map(|item| match item {
                Item::Fn(item_fn) => match &item_fn.sig.output {
                    syn::ReturnType::Type(_, ty) => {
                        let ret = type_last_segment(ty)?;
                        if ret == "Self" {
                            return None;
                        }
                        Some((item_fn.sig.ident.to_string(), ret))
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect();
        for item in items {
            match item {
                Item::Use(_) | Item::ForeignMod(_) => {}
                Item::Mod(item_mod) => {
                    let name = item_mod.ident.to_string();
                    let mut child_path = module_path.clone();
                    child_path.push(name.clone());
                    let child_test_only = test_only || has_cfg_test(&item_mod.attrs);
                    match &item_mod.content {
                        Some((_, items)) => {
                            self.collect_items(
                                items,
                                crate_name,
                                child_path,
                                &ModuleScope::default(),
                                dir,
                                file,
                                is_lib,
                                child_test_only,
                            )?;
                        }
                        None => {
                            let path_attr = item_mod.attrs.iter().find_map(path_attr_value);
                            let file = resolve_mod_file(dir, &name, path_attr.as_deref())
                                .ok_or_else(|| anyhow!("cannot find module file for `{name}`"))?;
                            self.collect_file(
                                crate_name,
                                &file,
                                child_path,
                                is_lib,
                                child_test_only,
                            )?;
                        }
                    }
                }
                Item::Fn(item_fn) => {
                    let (info, nested) = analyze_fn(
                        item_fn,
                        crate_name,
                        &module_path,
                        &scope,
                        None,
                        file,
                        is_lib,
                        test_only || has_cfg_test(&item_fn.attrs),
                        None,
                        &fn_returns,
                        &HashSet::new(),
                    );
                    self.add_fn(info);
                    for nested_fn in nested {
                        self.add_fn(nested_fn);
                    }
                }
                Item::Impl(item_impl) => {
                    let type_name = type_path_name(&item_impl.self_ty);
                    let impl_generics = generic_param_names(&item_impl.generics);
                    for impl_item in &item_impl.items {
                        if let syn::ImplItem::Fn(method) = impl_item {
                            let (info, nested) = analyze_fn(
                                &ItemFn {
                                    attrs: method.attrs.clone(),
                                    vis: method.vis.clone(),
                                    sig: method.sig.clone(),
                                    block: Box::new(method.block.clone()),
                                },
                                crate_name,
                                &module_path,
                                &scope,
                                type_name.clone(),
                                file,
                                is_lib,
                                test_only,
                                None,
                                &fn_returns,
                                &impl_generics,
                            );
                            self.add_fn(info);
                            for nested_fn in nested {
                                self.add_fn(nested_fn);
                            }
                        }
                    }
                }
                Item::Trait(item_trait) => {
                    let trait_name = item_trait.ident.to_string();
                    self.type_names.insert(trait_name.clone());
                    let trait_generics = generic_param_names(&item_trait.generics);
                    for trait_item in &item_trait.items {
                        if let syn::TraitItem::Fn(method) = trait_item {
                            if let Some(block) = &method.default {
                                let (info, nested) = analyze_fn(
                                    &ItemFn {
                                        attrs: method.attrs.clone(),
                                        vis: Visibility::Inherited,
                                        sig: method.sig.clone(),
                                        block: Box::new(block.clone()),
                                    },
                                    crate_name,
                                    &module_path,
                                    &scope,
                                    Some(trait_name.clone()),
                                    file,
                                    is_lib,
                                    test_only,
                                    None,
                                    &fn_returns,
                                    &trait_generics,
                                );
                                self.add_fn(info);
                                for nested_fn in nested {
                                    self.add_fn(nested_fn);
                                }
                            }
                        }
                    }
                }
                Item::Struct(item_struct) => {
                    self.type_names.insert(item_struct.ident.to_string());
                }
                Item::Enum(item_enum) => {
                    self.type_names.insert(item_enum.ident.to_string());
                }
                Item::Union(item_union) => {
                    self.type_names.insert(item_union.ident.to_string());
                }
                Item::Type(item_type) => {
                    // A type alias shadows a standard library type of
                    // the same name, so it counts as a workspace type
                    // for the std allowlist guard.
                    self.type_names.insert(item_type.ident.to_string());
                }
                Item::Static(item_static)
                    if item_static
                        .attrs
                        .iter()
                        .any(|attr| attr.path().is_ident("global_allocator")) =>
                {
                    self.has_custom_allocator = true;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn add_fn(&mut self, info: FnInfo) {
        if let Some(&idx) = self.fn_index.get(&info.path) {
            let existing = &mut self.fns[idx];
            existing.calls.extend(info.calls);
            existing.is_pub |= info.is_pub;
            existing.is_lib |= info.is_lib;
            existing.has_dyn |= info.has_dyn;
            return;
        }
        self.fn_index.insert(info.path.clone(), self.fns.len());
        self.fns.push(info);
    }

    fn finish(self) -> CallGraph {
        let mut nodes: HashSet<String> = self.fns.iter().map(|f| f.path.clone()).collect();
        let mut by_last: HashMap<String, Vec<String>> = HashMap::new();
        let mut by_last_two: HashMap<String, Vec<String>> = HashMap::new();
        for path in &nodes {
            let parts: Vec<&str> = path.split("::").collect();
            if let Some(last) = parts.last() {
                by_last
                    .entry(last.to_string())
                    .or_default()
                    .push(path.clone());
            }
            if parts.len() >= 2 {
                let key = parts[parts.len() - 2..].join("::");
                by_last_two.entry(key).or_default().push(path.clone());
            }
        }

        let mut adjacency: HashMap<String, Vec<Edge>> = HashMap::new();
        let mut unresolved: HashMap<String, Vec<Unresolved>> = HashMap::new();
        let mut roots: HashSet<String> = HashSet::new();
        // Every proper prefix of a node path is a module (or type) path,
        // so a re-export pointing at one names a real module.
        let mut prefixes: HashSet<String> = HashSet::new();
        for path in &nodes {
            let parts: Vec<&str> = path.split("::").collect();
            for i in 1..parts.len() {
                prefixes.insert(parts[..i].join("::"));
            }
        }
        let reexports = resolve_reexports(&self.reexports, &nodes, &prefixes, &self.dep_names);
        // Allocating standard library calls can only run user code
        // through a custom global allocator.
        let default_allocator = !self.has_custom_allocator;
        for func in &self.fns {
            if func.is_lib && func.is_pub && !func.is_test {
                roots.insert(func.path.clone());
            }
            if !func.is_lib && func.is_main && !func.is_test {
                roots.insert(func.path.clone());
            }
            for call in &func.calls {
                match resolve_call(
                    call,
                    func,
                    &nodes,
                    &by_last,
                    &by_last_two,
                    &self.type_names,
                    &self.dep_names,
                    &reexports,
                    default_allocator,
                ) {
                    Resolved::Target {
                        target,
                        line,
                        column,
                    } => {
                        nodes.insert(target.clone());
                        adjacency.entry(func.path.clone()).or_default().push(Edge {
                            target,
                            file: func.file.clone(),
                            line,
                            column,
                        });
                    }
                    Resolved::Unresolved(site) => {
                        unresolved.entry(func.path.clone()).or_default().push(site);
                    }
                    // A known-pure standard library call: no edge and
                    // no unresolved site, it cannot reach any target.
                    Resolved::Ignored => {}
                }
            }
        }
        for edges in adjacency.values_mut() {
            edges.sort();
            edges.dedup();
        }
        CallGraph {
            adjacency,
            roots,
            unresolved,
            bfs_cache: RefCell::new(None),
        }
    }
}

enum Resolved {
    Target {
        target: String,
        line: usize,
        column: usize,
    },
    Unresolved(Unresolved),
    /// A call proven to be a standard library function that cannot
    /// reach workspace or dependency code: neither an edge nor an
    /// unresolved site.
    Ignored,
}

#[allow(clippy::too_many_arguments)]
fn resolve_call(
    call: &RawCall,
    func: &FnInfo,
    nodes: &HashSet<String>,
    by_last: &HashMap<String, Vec<String>>,
    by_last_two: &HashMap<String, Vec<String>>,
    type_names: &HashSet<String>,
    dep_names: &HashSet<String>,
    reexports: &HashMap<String, String>,
    default_allocator: bool,
) -> Resolved {
    // The call's own position, carried through to the resolved edge.
    let (line, column) = match call {
        RawCall::Path { line, column, .. }
        | RawCall::Method { line, column, .. }
        | RawCall::Other { line, column, .. }
        | RawCall::Macro { line, column, .. } => (*line, *column),
    };
    let resolved = |target: String| Resolved::Target {
        target,
        line,
        column,
    };
    match call {
        RawCall::Macro {
            text,
            candidate,
            receiver_type,
            ..
        } => {
            // A method call inside a macro on a local of a known
            // standard library type, to a known-pure method, cannot
            // reach a target whether or not the macro emits the call.
            if let Some(ty) = receiver_type {
                if std_call_is_pure(ty, candidate, func, type_names, default_allocator) {
                    return Resolved::Ignored;
                }
            }
            Resolved::Unresolved(Unresolved {
                text: text.clone(),
                candidate: Some(candidate.clone()),
            })
        }
        RawCall::Other { text, .. } => Resolved::Unresolved(Unresolved {
            text: text.clone(),
            candidate: None,
        }),
        RawCall::Method {
            name,
            self_receiver,
            receiver_type,
            ..
        } => {
            // A method call on a trait object can land on any
            // implementation, so it never resolves to one target.
            if func.has_dyn {
                return Resolved::Unresolved(Unresolved {
                    text: format!("{name}()"),
                    candidate: Some(name.clone()),
                });
            }
            if *self_receiver {
                if let Some(ty) = &func.impl_type {
                    let key = format!("{ty}::{name}");
                    if let Some(paths) = by_last_two.get(&key) {
                        if paths.len() == 1 {
                            return resolved(paths[0].clone());
                        }
                    }
                }
            }
            // A method call on a local of a known type resolves through
            // the type's import: `let v: SmallVec = ...; v.insert_many()`
            // with `use smallvec::SmallVec` is a call to
            // `smallvec::SmallVec::insert_many`.
            if let Some(ty) = receiver_type {
                if let Some(base) = func.scope.imports.get(ty) {
                    let candidate = format!("{base}::{name}");
                    if nodes.contains(&candidate) || is_dep_path(&candidate, dep_names) {
                        return resolved(candidate);
                    }
                } else if type_names.contains(ty) {
                    let key = format!("{ty}::{name}");
                    if let Some(paths) = by_last_two.get(&key) {
                        if paths.len() == 1 {
                            return resolved(paths[0].clone());
                        }
                    }
                }
            }
            // A method call on a value of a known standard library
            // type, to a method that cannot call into workspace or
            // dependency code, is not an unknown edge either.
            if let Some(ty) = receiver_type {
                if std_call_is_pure(ty, name, func, type_names, default_allocator) {
                    return Resolved::Ignored;
                }
            }
            match by_last.get(name.as_str()) {
                Some(paths) if paths.len() == 1 => resolved(paths[0].clone()),
                _ => Resolved::Unresolved(Unresolved {
                    text: format!("{name}()"),
                    candidate: Some(name.clone()),
                }),
            }
        }
        RawCall::Path { segments, text, .. } => {
            let crate_name = func.path.split("::").next().unwrap_or("");
            let first = segments.first().map(String::as_str).unwrap_or("");
            let rest = &segments[1..];

            let join = |parts: &[String]| parts.join("::");
            let mut tries: Vec<String> = Vec::new();
            if first == "crate" {
                let mut parts = vec![crate_name.to_owned()];
                parts.extend(rest.iter().cloned());
                tries.push(join(&parts));
            } else if first == "self" {
                let mut parts = vec![crate_name.to_owned()];
                parts.extend(func.module_path.iter().cloned());
                parts.extend(rest.iter().cloned());
                tries.push(join(&parts));
            } else if first == "super" {
                let mut parts = vec![crate_name.to_owned()];
                if !func.module_path.is_empty() {
                    parts.extend(
                        func.module_path[..func.module_path.len() - 1]
                            .iter()
                            .cloned(),
                    );
                }
                parts.extend(rest.iter().cloned());
                tries.push(join(&parts));
            } else if first == crate_name {
                tries.push(text.clone());
            }
            // A call to a function in another workspace member, or to a
            // fully qualified local path as written.
            if nodes.contains(text) {
                return resolved(text.clone());
            }
            for candidate in &tries {
                if nodes.contains(candidate) {
                    return resolved(candidate.clone());
                }
            }
            // A call through a re-exported path: `pub use inner::helper;`
            // then `crate::helper()` reaches `inner::helper`.
            for candidate in std::iter::once(text.as_str()).chain(tries.iter().map(String::as_str))
            {
                if let Some(target) = expand_reexport(candidate, reexports, nodes, dep_names) {
                    return resolved(target);
                }
            }
            // Imported name: `use dep::foo;` then `foo()`.
            if let Some(base) = func.scope.imports.get(first) {
                let mut parts = vec![base.clone()];
                parts.extend(rest.iter().cloned());
                let expanded = join(&parts);
                if nodes.contains(&expanded) {
                    return resolved(expanded);
                }
                if is_dep_path(&expanded, dep_names) {
                    return resolved(expanded);
                }
                // The import points at a re-exported path.
                if let Some(target) = expand_reexport(&expanded, reexports, nodes, dep_names) {
                    return resolved(target);
                }
            }
            // Unqualified call: try the crate root, then the current module.
            let mut root_parts = vec![crate_name.to_owned()];
            root_parts.extend(segments.iter().cloned());
            let at_root = join(&root_parts);
            if nodes.contains(&at_root) {
                return resolved(at_root);
            }
            let mut mod_parts = vec![crate_name.to_owned()];
            mod_parts.extend(func.module_path.iter().cloned());
            mod_parts.extend(segments.iter().cloned());
            let in_module = join(&mod_parts);
            if nodes.contains(&in_module) {
                return resolved(in_module);
            }
            // Either may be a re-exported path.
            if let Some(target) = expand_reexport(&at_root, reexports, nodes, dep_names)
                .or_else(|| expand_reexport(&in_module, reexports, nodes, dep_names))
            {
                return resolved(target);
            }
            // Glob import: `use foo::*;` then `bar()`.
            for glob in &func.scope.globs {
                let expanded = format!("{glob}::{text}");
                if nodes.contains(&expanded) {
                    return resolved(expanded);
                }
            }
            // A call into a dependency crate by its crate name.
            if dep_names.contains(first) {
                return resolved(text.clone());
            }
            // A call through a local type: `Foo::bar()` where `Foo` is a
            // struct, enum, or trait defined in this workspace.
            if type_names.contains(first) && segments.len() >= 2 {
                let key = segments[segments.len() - 2..].join("::");
                if let Some(paths) = by_last_two.get(&key) {
                    if paths.len() == 1 {
                        return resolved(paths[0].clone());
                    }
                }
            }
            // Last resort: one function in the whole workspace with this
            // path suffix.
            let suffix_hits: Vec<&String> = if segments.len() == 1 {
                by_last
                    .get(&segments[0])
                    .map(|v| v.iter().collect())
                    .unwrap_or_default()
            } else if segments.len() == 2 {
                by_last_two
                    .get(&segments.join("::"))
                    .map(|v| v.iter().collect())
                    .unwrap_or_default()
            } else {
                nodes
                    .iter()
                    .filter(|p| p.ends_with(&format!("::{text}")))
                    .collect()
            };
            if suffix_hits.len() == 1 {
                return resolved(suffix_hits[0].clone());
            }
            // Calls to `extern "C"` declarations are foreign calls.
            if segments.len() == 1 && func.scope.extern_fns.contains(&segments[0]) {
                return Resolved::Unresolved(Unresolved {
                    text: text.clone(),
                    candidate: Some(text.clone()),
                });
            }
            // A call to a known-pure standard library constructor or
            // helper cannot reach workspace or dependency code, so it
            // is not an unknown edge. Only the two-segment
            // `Type::method` form is covered here; a fully qualified
            // `std::...::Type::method` call stays unresolved.
            if segments.len() == 2
                && std_call_is_pure(
                    &segments[0],
                    &segments[1],
                    func,
                    type_names,
                    default_allocator,
                )
            {
                return Resolved::Ignored;
            }
            // A call to a known-pure standard library module function,
            // e.g. `fs::write` with `use std::fs`, is not an unknown
            // edge either. The import must name a std module, so the
            // expanded path is the real std function; an import of a
            // different module of the same name does not match the
            // table and stays unresolved.
            if segments.len() == 2 {
                if let Some(base) = func.scope.imports.get(&segments[0]) {
                    let expanded = format!("{base}::{}", segments[1]);
                    if let Some(purity) = std_module_fn_purity(&expanded) {
                        let alloc_ok = matches!(purity, StdPurity::Pure) || default_allocator;
                        if alloc_ok {
                            return Resolved::Ignored;
                        }
                    }
                }
            }
            Resolved::Unresolved(Unresolved {
                text: text.clone(),
                candidate: Some(text.clone()),
            })
        }
    }
}

fn is_dep_path(path: &str, dep_names: &HashSet<String>) -> bool {
    path.split("::")
        .next()
        .is_some_and(|first| dep_names.contains(first))
}

/// How a standard library call relates to user code.
enum StdPurity {
    /// Never allocates and never calls user code: a plain constructor
    /// or a read-only query.
    Pure,
    /// Allocates through the global allocator and nothing else, so it
    /// can only run user code when the workspace defines a custom
    /// `#[global_allocator]`.
    Allocating,
}

/// A standard library `(type, method)` pair that provably cannot call
/// into workspace or dependency code, and how it relates to the global
/// allocator. The list is deliberately small: only constructors and
/// helpers whose standard library implementation moves or reads data
/// and never dispatches on a trait, drops a value, or runs a closure.
/// Anything not listed stays an unresolved call.
///
/// One boundary, stated plainly: a few entries take `AsRef` arguments
/// (`Path::new`, `PathBuf::push`), so a custom `AsRef` implementation
/// on an argument could in theory run user code. The callee itself
/// performs no dispatch on the receiver or on any value it owns; only
/// the argument conversion is left unverified, the same boundary the
/// module-function table below shares.
fn std_method_purity(ty: &str, method: &str) -> Option<StdPurity> {
    match (ty, method) {
        // Constructors that never allocate.
        ("Vec" | "String" | "Path" | "PathBuf", "new") | ("Mutex" | "RwLock", "new") => {
            Some(StdPurity::Pure)
        }
        // Read-only queries.
        ("str" | "String" | "Vec" | "slice", "is_empty") | ("str" | "String", "trim") => {
            Some(StdPurity::Pure)
        }
        // Constructors and appends that allocate through the global
        // allocator only.
        ("Arc" | "Rc" | "Box", "new")
        | ("Vec" | "String", "with_capacity")
        | ("Vec" | "String" | "PathBuf", "push")
        | ("String", "push_str") => Some(StdPurity::Allocating),
        _ => None,
    }
}

/// A standard library module function, by full path, that provably
/// cannot call into workspace or dependency code. The list is grown
/// from measured bindings: only functions that actually hide a verdict
/// in a real audit. `fs::read` allocates its buffer through the global
/// allocator; `fs::write` does not allocate. Both take `AsRef`
/// arguments, so the same boundary as `std_method_purity` applies.
fn std_module_fn_purity(path: &str) -> Option<StdPurity> {
    match path {
        "std::fs::write" => Some(StdPurity::Pure),
        "std::fs::read" => Some(StdPurity::Allocating),
        _ => None,
    }
}

/// Whether the type name `ty` still names the standard library type in
/// `func`: it must not be a workspace-defined type, a generic type
/// parameter, or an import of a different type, and no glob import may
/// be in scope to bring in a different type of the same name. An import
/// of the name from `std`, `core`, or `alloc` leaves it naming std,
/// but only when the import names the same type: `use foo::HashMap as
/// Vec` is shadowing even though the written name matches the table.
fn std_type_unshadowed(ty: &str, func: &FnInfo, type_names: &HashSet<String>) -> bool {
    if type_names.contains(ty) || func.generic_params.contains(ty) {
        return false;
    }
    if let Some(base) = func.scope.imports.get(ty) {
        let names_same_type = base.rsplit("::").next().is_some_and(|last| last == ty);
        return names_same_type
            && (base.starts_with("std::")
                || base.starts_with("core::")
                || base.starts_with("alloc::"));
    }
    // A glob import could bring a non-std type of this name into scope.
    func.scope.globs.is_empty()
}

/// Whether a call to `Type::method` (or a method call on a receiver of
/// that type) is a known-pure standard library call. Allocating entries
/// only count when the workspace uses the default global allocator.
fn std_call_is_pure(
    ty: &str,
    method: &str,
    func: &FnInfo,
    type_names: &HashSet<String>,
    default_allocator: bool,
) -> bool {
    let Some(purity) = std_method_purity(ty, method) else {
        return false;
    };
    if matches!(purity, StdPurity::Allocating) && !default_allocator {
        return false;
    }
    std_type_unshadowed(ty, func, type_names)
}

/// Names of the generic type parameters declared by `generics`.
fn generic_param_names(generics: &syn::Generics) -> HashSet<String> {
    generics
        .type_params()
        .map(|param| param.ident.to_string())
        .collect()
}

/// Follow recorded `pub use` re-exports to their real definitions.
/// Each raw entry maps a re-exported path to the path it was written
/// as, which may itself be a re-export or a path relative to the crate
/// root. Chains are followed; a cycle or a target that is neither a
/// function, a module prefix, nor a dependency path drops the entry,
/// so a call through it stays unresolved instead of guessing a target.
fn resolve_reexports(
    raw: &HashMap<String, String>,
    nodes: &HashSet<String>,
    prefixes: &HashSet<String>,
    dep_names: &HashSet<String>,
) -> HashMap<String, String> {
    let mut resolved = HashMap::new();
    for (exported, target) in raw {
        let crate_name = exported.split("::").next().unwrap_or("");
        let mut current = target.clone();
        let mut seen: HashSet<String> = HashSet::new();
        let mut found = None;
        while seen.insert(current.clone()) {
            if nodes.contains(&current)
                || prefixes.contains(&current)
                || is_dep_path(&current, dep_names)
            {
                found = Some(current.clone());
                break;
            }
            let next = raw.get(&current).cloned().or_else(|| {
                let prefixed = format!("{crate_name}::{current}");
                raw.get(&prefixed).cloned()
            });
            match next {
                Some(next) => current = next,
                None => {
                    let prefixed = format!("{crate_name}::{current}");
                    if nodes.contains(&prefixed) || prefixes.contains(&prefixed) {
                        found = Some(prefixed);
                    }
                    break;
                }
            }
        }
        if let Some(target) = found {
            resolved.insert(exported.clone(), target);
        }
    }
    resolved
}

/// Follow a re-exported path to its real definition. The path itself
/// may be a re-export, or it may start with a re-exported module,
/// e.g. `crate::sub::helper` where `sub` is re-exported from
/// elsewhere. The result is only returned when it names a function in
/// the graph or a dependency path, so a re-exported module never
/// invents a callee that does not exist.
fn expand_reexport(
    path: &str,
    reexports: &HashMap<String, String>,
    nodes: &HashSet<String>,
    dep_names: &HashSet<String>,
) -> Option<String> {
    let mut candidate = reexports.get(path).cloned();
    if candidate.is_none() {
        let mut end = path.len();
        while let Some(idx) = path[..end].rfind("::") {
            if let Some(target) = reexports.get(&path[..idx]) {
                candidate = Some(format!("{target}{}", &path[idx..]));
                break;
            }
            end = idx;
        }
    }
    candidate.filter(|c| nodes.contains(c) || is_dep_path(c, dep_names))
}

/// Whether an unresolved call written as `candidate` could be a call to
/// `target`: same path, same suffix, or same final segment.
fn candidate_matches(candidate: &str, target: &str) -> bool {
    if target == candidate || target.ends_with(&format!("::{candidate}")) {
        return true;
    }
    let target_last = target.rsplit("::").next().unwrap_or(target);
    let candidate_last = candidate.rsplit("::").next().unwrap_or(candidate);
    target_last == candidate_last
}

/// Analyse one function definition: record its path, visibility, and the
/// Locals bound exactly once, to a closure literal, and never
/// reassigned: calling one can only run that closure. A second binding
/// of the name anywhere in the body (another `let`, a match arm, an
/// `if let`, a closure parameter), a reassignment, or a parameter of
/// the same name all disqualify it.
fn single_closure_locals(block: &syn::Block, params: &HashSet<String>) -> HashSet<String> {
    let mut scan = ClosureLocalScan {
        binds: HashMap::new(),
        closure_binds: HashMap::new(),
        assigned: HashSet::new(),
    };
    visit::visit_block(&mut scan, block);
    scan.closure_binds
        .into_iter()
        .filter(|(ident, count)| {
            *count == 1
                && scan.binds.get(ident).copied().unwrap_or(0) == 1
                && !scan.assigned.contains(ident)
                && !params.contains(ident)
        })
        .map(|(ident, _)| ident)
        .collect()
}

struct ClosureLocalScan {
    /// Ident -> number of times bound by any pattern.
    binds: HashMap<String, usize>,
    /// Ident -> number of times bound to a closure literal.
    closure_binds: HashMap<String, usize>,
    /// Idents assigned to after binding.
    assigned: HashSet<String>,
}

impl<'ast> Visit<'ast> for ClosureLocalScan {
    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init {
            if matches!(init.expr.as_ref(), Expr::Closure(_)) {
                for ident in pat_idents(&node.pat) {
                    *self.closure_binds.entry(ident).or_default() += 1;
                }
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
        *self.binds.entry(node.ident.to_string()).or_default() += 1;
        visit::visit_pat_ident(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if let Expr::Path(path) = node.left.as_ref() {
            if path.qself.is_none() && path.path.segments.len() == 1 {
                self.assigned
                    .insert(path.path.segments[0].ident.to_string());
            }
        }
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        // Compound assignment (`f += x`) also reassigns the binding.
        // syn represents it as a binary expression with an assign op.
        if matches!(
            node.op,
            BinOp::AddAssign(_)
                | BinOp::SubAssign(_)
                | BinOp::MulAssign(_)
                | BinOp::DivAssign(_)
                | BinOp::RemAssign(_)
                | BinOp::BitXorAssign(_)
                | BinOp::BitAndAssign(_)
                | BinOp::BitOrAssign(_)
                | BinOp::ShlAssign(_)
                | BinOp::ShrAssign(_)
        ) {
            if let Expr::Path(path) = node.left.as_ref() {
                if path.qself.is_none() && path.path.segments.len() == 1 {
                    self.assigned
                        .insert(path.path.segments[0].ident.to_string());
                }
            }
        }
        visit::visit_expr_binary(self, node);
    }
}

/// calls in its body. Nested functions are returned separately.
/// `parent_path` is set for a function nested inside another function, in
/// which case its path is the enclosing path plus its name.
#[allow(clippy::too_many_arguments)]
fn analyze_fn(
    item_fn: &ItemFn,
    crate_name: &str,
    module_path: &[String],
    scope: &ModuleScope,
    impl_type: Option<String>,
    file: &Path,
    is_lib: bool,
    test_only: bool,
    parent_path: Option<&str>,
    fn_returns: &HashMap<String, String>,
    outer_generics: &HashSet<String>,
) -> (FnInfo, Vec<FnInfo>) {
    let name = item_fn.sig.ident.to_string();
    let path = match parent_path {
        Some(parent) => format!("{parent}::{name}"),
        None => {
            let mut parts: Vec<String> = vec![crate_name.to_owned()];
            parts.extend(module_path.iter().cloned());
            if let Some(ty) = &impl_type {
                parts.push(ty.clone());
            }
            parts.push(name.clone());
            parts.join("::")
        }
    };

    let is_pub = matches!(item_fn.vis, Visibility::Public(_));
    let is_test = item_fn
        .attrs
        .iter()
        .any(|attr| attr.path().is_ident("test"));
    let is_main =
        parent_path.is_none() && impl_type.is_none() && module_path.is_empty() && name == "main";
    // Generic type parameters in scope: the function's own plus the
    // enclosing impl or trait block's. Nested functions cannot use the
    // enclosing function's parameters, so they get none here.
    let mut generic_params = generic_param_names(&item_fn.sig.generics);
    generic_params.extend(outer_generics.iter().cloned());

    let mut visitor = FnVisitor {
        own_path: path.clone(),
        crate_name: crate_name.to_owned(),
        module_path: module_path.to_vec(),
        scope: scope.clone(),
        impl_type: impl_type.clone(),
        file: file.to_path_buf(),
        is_lib,
        calls: Vec::new(),
        has_dyn: false,
        fn_returns: fn_returns.clone(),
        closure_locals: single_closure_locals(
            &item_fn.block,
            &item_fn
                .sig
                .inputs
                .iter()
                .filter_map(|arg| match arg {
                    FnArg::Typed(pat) => Some(pat_idents(&pat.pat)),
                    FnArg::Receiver(_) => None,
                })
                .flatten()
                .collect(),
        ),
        locals: item_fn
            .sig
            .inputs
            .iter()
            .filter_map(|arg| match arg {
                FnArg::Typed(pat) => Some(pat_idents(&pat.pat)),
                FnArg::Receiver(_) => None,
            })
            .flatten()
            .collect(),
        local_types: item_fn
            .sig
            .inputs
            .iter()
            .filter_map(|arg| match arg {
                FnArg::Typed(pat) => {
                    let ident = match pat.pat.as_ref() {
                        Pat::Ident(pat_ident) => pat_ident.ident.to_string(),
                        _ => return None,
                    };
                    let ty = type_last_segment(&pat.ty)?;
                    Some((ident, ty))
                }
                FnArg::Receiver(_) => None,
            })
            .collect(),
        pending: Vec::new(),
    };
    // Visit the signature types (where `dyn Trait` usually appears) and
    // the body. The body visitor handles nested functions itself.
    visit::visit_generics(&mut visitor, &item_fn.sig.generics);
    for arg in &item_fn.sig.inputs {
        if let FnArg::Typed(pat) = arg {
            visitor.visit_type(&pat.ty);
        }
    }
    if let syn::ReturnType::Type(_, ty) = &item_fn.sig.output {
        visitor.visit_type(ty);
    }
    visit::visit_block(&mut visitor, &item_fn.block);

    let info = FnInfo {
        path,
        module_path: module_path.to_vec(),
        scope: scope.clone(),
        impl_type,
        generic_params,
        is_pub,
        is_test: is_test || test_only,
        is_main,
        is_lib,
        file: file.to_path_buf(),
        calls: visitor.calls,
        has_dyn: visitor.has_dyn,
    };
    (info, visitor.pending)
}

/// Visitor over one function body, collecting calls and `dyn` use.
struct FnVisitor {
    own_path: String,
    crate_name: String,
    module_path: Vec<String>,
    scope: ModuleScope,
    impl_type: Option<String>,
    file: PathBuf,
    is_lib: bool,
    calls: Vec<RawCall>,
    has_dyn: bool,
    /// Functions in this module and their declared return types.
    fn_returns: HashMap<String, String>,
    /// Locals bound exactly once to a closure literal and never
    /// reassigned; calling one can only run that closure.
    closure_locals: HashSet<String>,
    locals: HashSet<String>,
    /// Local binding -> last segment of its type, when the type is
    /// known from a parameter or `let` ascription.
    local_types: HashMap<String, String>,
    pending: Vec<FnInfo>,
}

impl<'ast> Visit<'ast> for FnVisitor {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let start = node.span().start();
        let (line, column) = (start.line, start.column + 1);
        match node.func.as_ref() {
            Expr::Path(path) if path.qself.is_none() => {
                let segments: Vec<String> = path
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                if segments.len() == 1 && self.locals.contains(&segments[0]) {
                    // A call through a local bound to a single closure
                    // literal can only run that closure, and the
                    // closure body is already collected as calls of
                    // this function, so the call adds no unknown
                    // target. Anything else bound to a local (a
                    // function item, a parameter) stays unresolved.
                    if !self.closure_locals.contains(&segments[0]) {
                        self.calls.push(RawCall::Other {
                            text: segments[0].clone(),
                            line,
                            column,
                        });
                    }
                } else {
                    self.calls.push(RawCall::Path {
                        text: segments.join("::"),
                        segments,
                        line,
                        column,
                    });
                }
            }
            Expr::Path(path) => {
                // `<T as Trait>::method()`: the trait method name is the
                // only part known statically.
                let name = path
                    .path
                    .segments
                    .last()
                    .map(|s| s.ident.to_string())
                    .unwrap_or_default();
                self.calls.push(RawCall::Method {
                    name,
                    self_receiver: false,
                    receiver_type: None,
                    line,
                    column,
                });
            }
            _ => {
                self.calls.push(RawCall::Other {
                    text: "non-path callee".to_owned(),
                    line,
                    column,
                });
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let start = node.span().start();
        let (line, column) = (start.line, start.column + 1);
        let self_receiver = matches!(
            node.receiver.as_ref(),
            Expr::Path(p)
                if p.qself.is_none()
                    && p.path.segments.len() == 1
                    && p.path.segments[0].ident == "self"
        );
        let receiver_type = match node.receiver.as_ref() {
            Expr::Path(p) if p.qself.is_none() && p.path.segments.len() == 1 => self
                .local_types
                .get(&p.path.segments[0].ident.to_string())
                .cloned(),
            _ => None,
        };
        self.calls.push(RawCall::Method {
            name: node.method.to_string(),
            self_receiver,
            receiver_type,
            line,
            column,
        });
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        let start = node.span().start();
        record_macro_calls(
            &mut self.calls,
            &node.mac,
            start.line,
            start.column + 1,
            &self.local_types,
        );
        visit::visit_expr_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        let start = node.span().start();
        record_macro_calls(
            &mut self.calls,
            &node.mac,
            start.line,
            start.column + 1,
            &self.local_types,
        );
        visit::visit_stmt_macro(self, node);
    }

    fn visit_type_trait_object(&mut self, node: &'ast syn::TypeTraitObject) {
        self.has_dyn = true;
        visit::visit_type_trait_object(self, node);
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        for ident in pat_idents(&node.pat) {
            self.locals.insert(ident);
        }
        // A `let` with a type ascription records the binding's type.
        if let Pat::Type(pat_type) = &node.pat {
            if let Pat::Ident(pat_ident) = pat_type.pat.as_ref() {
                if let Some(ty) = type_last_segment(&pat_type.ty) {
                    self.local_types.insert(pat_ident.ident.to_string(), ty);
                }
            }
        }
        // `let v = Type::assoc(...)` records the binding as that type.
        // Only an uppercase first segment is treated as a type name;
        // a lowercase one is a module path, not a type.
        if let Some(init) = &node.init {
            if let Expr::Call(call) = init.expr.as_ref() {
                if let Expr::Path(path) = call.func.as_ref() {
                    if path.path.segments.len() >= 2 {
                        let first = path.path.segments[0].ident.to_string();
                        if first.starts_with(|c: char| c.is_ascii_uppercase()) {
                            let idents = pat_idents(&node.pat);
                            if idents.len() == 1 {
                                self.local_types.insert(idents[0].clone(), first);
                            }
                        }
                    }
                }
            }
        }
        // `let v = make()` where `make` is a function in this module:
        // the binding has the function's declared return type. A local
        // or an import of the same name shadows the function, so those
        // names do not count.
        if let Some(init) = &node.init {
            if let Expr::Call(call) = init.expr.as_ref() {
                if let Expr::Path(path) = call.func.as_ref() {
                    if path.qself.is_none() && path.path.segments.len() == 1 {
                        let name = path.path.segments[0].ident.to_string();
                        if let Some(ret) = self.fn_returns.get(&name) {
                            if !self.locals.contains(&name)
                                && !self.scope.imports.contains_key(&name)
                            {
                                let idents = pat_idents(&node.pat);
                                if idents.len() == 1 && !self.local_types.contains_key(&idents[0]) {
                                    self.local_types.insert(idents[0].clone(), ret.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let mut added = Vec::new();
        for pat in &node.inputs {
            for ident in pat_idents(pat) {
                if self.locals.insert(ident.clone()) {
                    added.push(ident);
                }
            }
        }
        visit::visit_expr_closure(self, node);
        for ident in added {
            self.locals.remove(&ident);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let (info, mut nested) = analyze_fn(
            node,
            &self.crate_name,
            &self.module_path,
            &self.scope,
            self.impl_type.clone(),
            &self.file,
            self.is_lib,
            false,
            Some(&self.own_path),
            &self.fn_returns,
            &HashSet::new(),
        );
        self.pending.append(&mut nested);
        self.pending.push(info);
    }
}

/// Record the call-like identifiers inside one macro invocation as
/// unresolved candidates, so a target named in a macro body is
/// `Unknown` instead of a false `Unreachable`.
///
/// Limits, stated plainly because this is a heuristic, not expansion:
/// only the invocation's own token stream is read, never the macro's
/// expansion, so a call the macro generates without naming it in its
/// input (a proc macro emitting a fresh identifier, `concat_idents!`,
/// `paste!`, or a `macro_rules!` arm invoked with no arguments naming
/// the callee) is still missed and can still yield a false
/// `Unreachable`. Macro definitions (`macro_rules!` bodies) are not
/// scanned at all, so an invocation only taints its own enclosing
/// function. Bare identifiers passed as values (`m!(bar)`) are not
/// candidates, only call-shaped `name(...)`, `a::b(...)`, and
/// `x.method(...)`. A method call records just the method name, so it
/// taints any target with that final segment, the same scoping as any
/// other unresolved method call, unless the receiver is a local of a
/// known standard library type and the method is known-pure, in which
/// case no candidate is recorded: whether or not the macro emits the
/// call, it cannot reach a target.
fn record_macro_calls(
    calls: &mut Vec<RawCall>,
    mac: &syn::Macro,
    line: usize,
    column: usize,
    local_types: &HashMap<String, String>,
) {
    let name = mac
        .path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();
    for (candidate, receiver_type) in macro_call_candidates(&mac.tokens, local_types) {
        calls.push(RawCall::Macro {
            text: format!("{name}! may call {candidate}"),
            candidate,
            receiver_type,
            line,
            column,
        });
    }
}

/// Call-like identifiers in a macro invocation's token stream:
/// `name(...)`, `a::b::c(...)`, and `.method(...)`, including calls
/// nested inside macro arguments and inside nested macro invocations.
/// Generic arguments (`foo::<T>()`) are skipped over. Keywords that
/// can sit before a parenthesized group without being a call, such as
/// `if (cond)`, are not candidates. Each candidate carries the type of
/// its receiver when the call is a method call on a plain local of a
/// known type: the token before the dot must be that local, not a
/// field (`a.b.trim()`), a path (`a::b.trim()`), or a grouped
/// expression (`foo(bar).trim()`), which the [`Flat::Close`] markers
/// and the token before it rule out.
fn macro_call_candidates(
    tokens: &proc_macro2::TokenStream,
    local_types: &HashMap<String, String>,
) -> Vec<(String, Option<String>)> {
    let mut flat = Vec::new();
    flatten_tokens(tokens, &mut flat);
    let mut candidates: Vec<(String, Option<String>)> = Vec::new();
    let mut i = 0;
    while i < flat.len() {
        match &flat[i] {
            Flat::Ident(name) => {
                // An ident right after a dot is a method name, handled
                // by the dot branch below, not a path-call callee:
                // without this, `title.trim()` records both
                // `("trim", Some("str"))` and `("trim", None)`, and the
                // second one taints the query the first one clears.
                if !NON_CALL_KEYWORDS.contains(&name.as_str())
                    && !(i > 0 && matches!(flat[i - 1], Flat::Punct('.', _)))
                {
                    let mut parts = vec![name.clone()];
                    let mut j = i + 1;
                    while j + 2 < flat.len() {
                        let is_colon_colon =
                            matches!(&flat[j], Flat::Punct(':', proc_macro2::Spacing::Joint))
                                && matches!(
                                    &flat[j + 1],
                                    Flat::Punct(':', proc_macro2::Spacing::Alone)
                                );
                        if !is_colon_colon {
                            break;
                        }
                        match &flat[j + 2] {
                            Flat::Ident(next) => {
                                parts.push(next.clone());
                                j += 3;
                            }
                            _ => break,
                        }
                    }
                    j = skip_angle_args(&flat, j);
                    // A closing group marker between the name and the
                    // opening paren is a parenthesized callee, as in
                    // `(foo)()`: the call still names `foo`.
                    while j < flat.len() && matches!(flat[j], Flat::Close) {
                        j += 1;
                    }
                    if j < flat.len() && matches!(flat[j], Flat::Paren) {
                        let candidate = parts.join("::");
                        let entry = (candidate, None);
                        if !candidates.contains(&entry) {
                            candidates.push(entry);
                        }
                    }
                }
                i += 1;
            }
            Flat::Punct('.', _) => {
                if let Some(Flat::Ident(name)) = flat.get(i + 1) {
                    if !NON_CALL_KEYWORDS.contains(&name.as_str()) {
                        let mut j = i + 2;
                        j = skip_angle_args(&flat, j);
                        while j < flat.len() && matches!(flat[j], Flat::Close) {
                            j += 1;
                        }
                        if j < flat.len() && matches!(flat[j], Flat::Paren) {
                            let candidate = name.clone();
                            let receiver_type = macro_receiver_type(&flat, i, local_types);
                            let entry = (candidate, receiver_type);
                            if !candidates.contains(&entry) {
                                candidates.push(entry);
                            }
                        }
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    candidates
}

/// The type of the receiver of a method call whose dot is at `dot` in
/// the flattened token stream, when the receiver is a plain local of a
/// known type. The token before the dot must be that local's name, and
/// the token before that must not be an ident, a dot, a colon, or a
/// group close, which would make it a field, a path, or a grouped
/// expression instead. An opening paren before it is fine: the call is
/// an argument like `foo(title.trim())`, where `title` still names the
/// local.
fn macro_receiver_type(
    flat: &[Flat],
    dot: usize,
    local_types: &HashMap<String, String>,
) -> Option<String> {
    let receiver = match flat.get(dot.checked_sub(1)?) {
        Some(Flat::Ident(ident)) => ident,
        _ => return None,
    };
    if dot >= 2 {
        match &flat[dot - 2] {
            Flat::Ident(_) | Flat::Punct('.', _) | Flat::Punct(':', _) | Flat::Close => {
                return None;
            }
            _ => {}
        }
    }
    local_types.get(receiver).cloned()
}

/// If `flat[j]` opens generic arguments (`<...>`), the index just past
/// the matching `>`. Otherwise `j` unchanged. A `<` that turns out to
/// be a comparison leaves no matching `>`, so the index runs past the
/// end and no candidate is recorded for the preceding identifier.
fn skip_angle_args(flat: &[Flat], mut j: usize) -> usize {
    if j >= flat.len() || !matches!(flat[j], Flat::Punct('<', _)) {
        return j;
    }
    let mut depth = 0;
    while j < flat.len() {
        match &flat[j] {
            Flat::Punct('<', _) => depth += 1,
            Flat::Punct('>', _) => {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
            _ => {}
        }
        j += 1;
    }
    flat.len()
}

/// One token of a macro invocation, flattened for call scanning. A
/// parenthesized group becomes a [`Flat::Paren`] marker followed by its
/// contents, so `foo(bar())` reads as `foo ( bar (`. Every group also
/// contributes a [`Flat::Close`] marker after its contents, so a
/// receiver expression that ends with a group, like the `foo(bar)` in
/// `foo(bar).trim()` or the `Foo { x: 1 }` in `Foo { x: 1 }.trim()`,
/// is not mistaken for the plain local before the dot. Brace and
/// bracket groups contribute only their contents plus the close
/// marker, so a struct literal `Foo { x: 1 }` does not look like a
/// call to `Foo`.
enum Flat {
    Ident(String),
    Punct(char, proc_macro2::Spacing),
    Paren,
    Close,
}

fn flatten_tokens(tokens: &proc_macro2::TokenStream, out: &mut Vec<Flat>) {
    for tree in tokens.clone() {
        match tree {
            proc_macro2::TokenTree::Group(group) => {
                if group.delimiter() == proc_macro2::Delimiter::Parenthesis {
                    out.push(Flat::Paren);
                }
                flatten_tokens(&group.stream(), out);
                out.push(Flat::Close);
            }
            proc_macro2::TokenTree::Ident(ident) => out.push(Flat::Ident(ident.to_string())),
            proc_macro2::TokenTree::Punct(punct) => {
                out.push(Flat::Punct(punct.as_char(), punct.spacing()))
            }
            proc_macro2::TokenTree::Literal(_) => {}
        }
    }
}

/// Keywords that can sit directly before a parenthesized group without
/// being a call, e.g. `if (cond)` or `return (x)`. They cannot name a
/// function outside raw identifiers, so they are not candidates.
const NON_CALL_KEYWORDS: &[&str] = &[
    "as", "async", "await", "const", "crate", "dyn", "else", "false", "fn", "for", "if", "impl",
    "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "static",
    "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while",
];

/// All binding idents in a pattern.
fn pat_idents(pat: &Pat) -> Vec<String> {
    let mut idents = Vec::new();
    match pat {
        Pat::Ident(pat_ident) => idents.push(pat_ident.ident.to_string()),
        Pat::Reference(pat_ref) => idents.extend(pat_idents(&pat_ref.pat)),
        Pat::Tuple(pat_tuple) => {
            for elem in &pat_tuple.elems {
                idents.extend(pat_idents(elem));
            }
        }
        Pat::TupleStruct(pat_tuple) => {
            for elem in &pat_tuple.elems {
                idents.extend(pat_idents(elem));
            }
        }
        Pat::Struct(pat_struct) => {
            for field in &pat_struct.fields {
                idents.extend(pat_idents(&field.pat));
            }
        }
        Pat::Slice(pat_slice) => {
            for elem in &pat_slice.elems {
                idents.extend(pat_idents(elem));
            }
        }
        Pat::Or(pat_or) => {
            for case in &pat_or.cases {
                idents.extend(pat_idents(case));
            }
        }
        Pat::Type(pat_type) => idents.extend(pat_idents(&pat_type.pat)),
        _ => {}
    }
    idents
}

/// Last segment of a path type, through references: `&SmallVec` gives
/// `SmallVec`, `SmallVec<[u8; 4]>` gives `SmallVec`. A slice type gives
/// `slice`, so a method call on a `&[T]` receiver can be matched
/// against the standard library slice methods.
fn type_last_segment(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(type_path) => type_path.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(type_ref) => type_last_segment(&type_ref.elem),
        Type::Slice(_) => Some("slice".to_owned()),
        _ => None,
    }
}

/// The last segment of a `Type::Path`, e.g. `Foo` for `Foo` or `a::Foo`.
fn type_path_name(ty: &Type) -> Option<String> {
    if let Type::Path(type_path) = ty {
        type_path.path.segments.last().map(|s| s.ident.to_string())
    } else {
        None
    }
}

fn has_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .meta
                .require_list()
                .map(|list| list.tokens.to_string().contains("test"))
                .unwrap_or(false)
    })
}

/// The string value of `#[path = "..."]`, if present.
fn path_attr_value(attr: &Attribute) -> Option<String> {
    if !attr.path().is_ident("path") {
        return None;
    }
    if let syn::Meta::NameValue(name_value) = &attr.meta {
        if let Expr::Lit(expr_lit) = &name_value.value {
            if let syn::Lit::Str(lit) = &expr_lit.lit {
                return Some(lit.value());
            }
        }
    }
    None
}

/// Find the file for `mod name;` declared in directory `dir`.
fn resolve_mod_file(dir: &Path, name: &str, path_attr: Option<&str>) -> Option<PathBuf> {
    if let Some(attr) = path_attr {
        let candidate = dir.join(attr);
        if candidate.is_file() {
            return Some(candidate);
        }
        let with_mod = candidate.join("mod.rs");
        if with_mod.is_file() {
            return Some(with_mod);
        }
        return None;
    }
    let direct = dir.join(format!("{name}.rs"));
    if direct.is_file() {
        return Some(direct);
    }
    let nested = dir.join(name).join("mod.rs");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

/// Record one `use` tree into the module scope. When `is_pub`, the
/// tree is also a re-export: the exported path is recorded in
/// `reexports` so calls through it resolve to the real definition.
/// Glob re-exports are not recorded; calls through them stay
/// unresolved rather than guessed at.
#[allow(clippy::too_many_arguments)]
fn add_use_tree(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    scope: &mut ModuleScope,
    crate_name: &str,
    module_path: &[String],
    is_pub: bool,
    module_full_path: &[String],
    reexports: &mut HashMap<String, String>,
) {
    match tree {
        UseTree::Path(use_path) => {
            prefix.push(use_path.ident.to_string());
            add_use_tree(
                &use_path.tree,
                prefix,
                scope,
                crate_name,
                module_path,
                is_pub,
                module_full_path,
                reexports,
            );
            prefix.pop();
        }
        UseTree::Name(use_name) => {
            let resolved = resolve_use_prefix(prefix, crate_name, module_path);
            if use_name.ident == "self" {
                if let Some(last) = resolved.last() {
                    let alias = last.clone();
                    scope.imports.insert(alias, resolved.join("::"));
                }
                return;
            }
            let mut full = resolved;
            full.push(use_name.ident.to_string());
            if is_pub {
                let mut exported = module_full_path.to_vec();
                exported.push(use_name.ident.to_string());
                reexports.insert(exported.join("::"), full.join("::"));
            }
            scope
                .imports
                .insert(use_name.ident.to_string(), full.join("::"));
        }
        UseTree::Rename(use_rename) => {
            let mut full = resolve_use_prefix(prefix, crate_name, module_path);
            full.push(use_rename.ident.to_string());
            if is_pub {
                let mut exported = module_full_path.to_vec();
                exported.push(use_rename.rename.to_string());
                reexports.insert(exported.join("::"), full.join("::"));
            }
            scope
                .imports
                .insert(use_rename.rename.to_string(), full.join("::"));
        }
        UseTree::Glob(_) => {
            let full = resolve_use_prefix(prefix, crate_name, module_path);
            scope.globs.push(full.join("::"));
        }
        UseTree::Group(use_group) => {
            for item in &use_group.items {
                add_use_tree(
                    item,
                    prefix,
                    scope,
                    crate_name,
                    module_path,
                    is_pub,
                    module_full_path,
                    reexports,
                );
            }
        }
    }
}

/// Resolve a `use` prefix, expanding a leading `crate`/`self`/`super`.
fn resolve_use_prefix(prefix: &[String], crate_name: &str, module_path: &[String]) -> Vec<String> {
    match prefix.first().map(String::as_str) {
        Some("crate") => {
            let mut out = vec![crate_name.to_owned()];
            out.extend(prefix[1..].iter().cloned());
            out
        }
        Some("self") => {
            let mut out = vec![crate_name.to_owned()];
            out.extend(module_path.iter().cloned());
            out.extend(prefix[1..].iter().cloned());
            out
        }
        Some("super") => {
            let mut out = vec![crate_name.to_owned()];
            if !module_path.is_empty() {
                out.extend(module_path[..module_path.len() - 1].iter().cloned());
            }
            out.extend(prefix[1..].iter().cloned());
            out
        }
        _ => prefix.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lib(src: &str) -> CallGraph {
        CallGraph::from_source("testcrate", src, true)
    }

    fn reachable(graph: &CallGraph, target: &str) -> Vec<String> {
        match graph.query(target) {
            Reachability::Reachable { chain } => chain,
            other => panic!("expected Reachable for {target}, got {other:?}"),
        }
    }

    #[test]
    fn free_function_chain() {
        let graph = lib("pub fn a() { b(); } fn b() { c(); } fn c() {} fn dead() {}");
        assert_eq!(
            reachable(&graph, "testcrate::c"),
            ["testcrate::a", "testcrate::b", "testcrate::c"]
        );
        assert_eq!(graph.query("testcrate::dead"), Reachability::Unreachable);
        assert_eq!(
            graph.query("testcrate::a"),
            Reachability::Reachable {
                chain: vec!["testcrate::a".to_owned()],
            }
        );
    }

    #[test]
    fn hyphenated_crate_name_is_reachable() {
        // Graph nodes spell a hyphenated crate with underscores, as in
        // Rust source; the advisory name keeps the hyphen. Before this
        // fix, a used hyphenated crate looked unreachable at crate
        // level, so an advisory with no function data and no derivable
        // diff got a false Unreachable instead of Unknown.
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "pub fn entry() { quick_xml::read(); }",
            true,
            &["quick_xml"],
        );
        assert!(graph.crate_reachable("quick-xml"));
        assert!(graph.crate_reachable("quick_xml"));
        assert!(!graph.crate_reachable("other-crate"));
    }

    #[test]
    fn test_functions_are_not_roots() {
        let graph = lib("#[test] fn check() { helper(); } fn helper() {} pub fn api() {}");
        assert_eq!(graph.query("testcrate::helper"), Reachability::Unreachable);
        assert_eq!(reachable(&graph, "testcrate::api"), ["testcrate::api"]);
    }

    #[test]
    fn bin_main_is_a_root() {
        let graph = CallGraph::from_source("testcrate", "fn main() { run(); } fn run() {}", false);
        assert_eq!(
            reachable(&graph, "testcrate::run"),
            ["testcrate::main", "testcrate::run"]
        );
    }

    #[test]
    fn module_paths_and_use_imports() {
        let graph =
            lib("mod inner { fn helper() {} } use crate::inner::helper; pub fn a() { helper(); }");
        assert_eq!(
            reachable(&graph, "testcrate::inner::helper"),
            ["testcrate::a", "testcrate::inner::helper"]
        );
    }

    #[test]
    fn method_call_with_one_impl_resolves() {
        let graph = lib(
            "pub struct Foo; impl Foo { fn work(&self) {} fn run(&self) { self.work(); } } pub fn a(f: &Foo) { f.run(); }",
        );
        assert_eq!(
            reachable(&graph, "testcrate::Foo::work"),
            [
                "testcrate::a",
                "testcrate::Foo::run",
                "testcrate::Foo::work"
            ]
        );
    }

    #[test]
    fn dyn_dispatch_is_unknown_not_unreachable() {
        let graph = lib("trait Speak { fn speak(&self); } struct Cat; struct Dog;
             impl Speak for Cat { fn speak(&self) {} }
             impl Speak for Dog { fn speak(&self) {} }
             fn via_dyn(s: &dyn Speak) { s.speak(); }
             pub fn entry() { via_dyn(&Cat); } fn dead() {}");
        assert!(matches!(
            graph.query("testcrate::Cat::speak"),
            Reachability::Unknown { .. }
        ));
        assert!(matches!(
            graph.query("testcrate::Dog::speak"),
            Reachability::Unknown { .. }
        ));
        assert_eq!(graph.query("testcrate::dead"), Reachability::Unreachable);
    }

    #[test]
    fn fn_pointer_call_taints_the_caller() {
        let graph = lib("pub fn entry(f: fn()) { f(); } fn dead() {}");
        assert!(matches!(
            graph.query("testcrate::dead"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn unresolved_named_call_can_hide_the_target() {
        let graph = lib("mod inner { fn foo() {} } pub fn entry() { other::foo(); }");
        // `other::foo` cannot be resolved, and its final segment matches
        // the target, so the target may be reached through it.
        assert!(matches!(
            graph.query("testcrate::inner::foo"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn macro_body_call_is_unknown_not_unreachable() {
        let graph = lib("pub fn entry() { foo! { bar(); } } fn bar() {}");
        assert!(matches!(
            graph.query("testcrate::bar"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn macro_call_with_semicolon_is_unknown() {
        let graph = lib("pub fn entry() { foo! { bar(); }; } fn bar() {}");
        assert!(matches!(
            graph.query("testcrate::bar"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn nested_macro_call_is_unknown() {
        let graph = lib("pub fn entry() { outer! { inner! { bar(); } } } fn bar() {}");
        assert!(matches!(
            graph.query("testcrate::bar"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn macro_method_call_is_unknown() {
        let graph = lib("pub fn entry(v: Unrelated) { m! { v.do_thing(); } } fn do_thing() {}");
        assert!(matches!(
            graph.query("testcrate::do_thing"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn macro_without_the_target_does_not_taint() {
        let graph =
            lib("pub fn entry() { vec![1, 2]; println!(\"hi\"); foo! { other(); } } fn dead() {}");
        assert_eq!(graph.query("testcrate::dead"), Reachability::Unreachable);
    }

    #[test]
    fn macro_in_dead_function_does_not_taint() {
        let graph = lib("pub fn entry() {} fn unused() { m! { bar(); } } fn bar() {}");
        assert_eq!(graph.query("testcrate::bar"), Reachability::Unreachable);
    }

    #[test]
    fn macro_call_in_argument_is_unknown() {
        let graph = lib("pub fn entry() { println!(\"{}\", bar()); } fn bar() {}");
        assert!(matches!(
            graph.query("testcrate::bar"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn resolved_call_next_to_macro_still_resolves() {
        let graph = lib("pub fn entry() { helper(); m! { x(); } } fn helper() {}");
        assert_eq!(
            reachable(&graph, "testcrate::helper"),
            ["testcrate::entry", "testcrate::helper"]
        );
    }

    #[test]
    fn method_call_on_typed_local_resolves_to_dep() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use smallvec::SmallVec; pub fn entry() { let v: SmallVec<[u8; 4]> = SmallVec::new(); v.insert_many(0, [1, 2, 3]); }",
            true,
            &["smallvec"],
        );
        assert_eq!(
            reachable(&graph, "smallvec::SmallVec::insert_many"),
            ["testcrate::entry", "smallvec::SmallVec::insert_many"]
        );
    }

    #[test]
    fn method_call_on_typed_param_resolves_to_dep() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use smallvec::SmallVec; pub fn entry(v: &mut SmallVec<[u8; 4]>) { v.insert_many(0, [1]); }",
            true,
            &["smallvec"],
        );
        assert_eq!(
            reachable(&graph, "smallvec::SmallVec::insert_many"),
            ["testcrate::entry", "smallvec::SmallVec::insert_many"]
        );
    }

    #[test]
    fn method_call_on_untyped_local_stays_unknown() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "pub fn entry(v: Unrelated) { v.insert_many(0, [1]); }",
            true,
            &["smallvec"],
        );
        // The receiver's type is not imported, so the call cannot be
        // tied to smallvec, but it could still be that method.
        assert!(matches!(
            graph.query("smallvec::SmallVec::insert_many"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn missing_target_is_unreachable_when_nothing_hides_it() {
        let graph = lib("pub fn a() {}");
        // `nope` is not in the graph and no call in `a` could be a call
        // to it, so it cannot be reached.
        assert_eq!(graph.query("testcrate::nope"), Reachability::Unreachable);
    }

    #[test]
    fn missing_target_is_unknown_when_hidden() {
        let graph = lib("pub fn entry() { other::foo(); }");
        // `other::foo` cannot be resolved and its final segment matches
        // the missing target, so the target may be reached through it.
        assert!(matches!(
            graph.query("testcrate::missing::foo"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn extern_fn_call_is_unresolved() {
        let graph =
            lib("extern \"C\" { fn ffi_thing(); } pub fn entry() { ffi_thing(); } fn dead() {}");
        assert_eq!(graph.query("testcrate::dead"), Reachability::Unreachable);
        assert!(matches!(
            graph.query("testcrate::ffi_thing"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn reexported_function_resolves_through_crate_path() {
        let graph = lib(
            "mod inner { fn helper() {} } pub use inner::helper; pub fn a() { crate::helper(); }",
        );
        assert_eq!(
            reachable(&graph, "testcrate::inner::helper"),
            ["testcrate::a", "testcrate::inner::helper"]
        );
    }

    #[test]
    fn reexport_imported_into_another_module_resolves() {
        let graph = lib(
            "mod inner { fn helper() {} } pub use inner::helper; mod other { use crate::helper; pub fn b() { helper(); } }",
        );
        assert_eq!(
            reachable(&graph, "testcrate::inner::helper"),
            ["testcrate::other::b", "testcrate::inner::helper"]
        );
    }

    #[test]
    fn renamed_reexport_resolves() {
        let graph = lib("mod foo { fn bar() {} } pub use foo::bar as baz; pub fn a() { baz(); }");
        assert_eq!(
            reachable(&graph, "testcrate::foo::bar"),
            ["testcrate::a", "testcrate::foo::bar"]
        );
    }

    #[test]
    fn chained_reexport_resolves_to_real_definition() {
        let graph = lib(
            "mod deep { fn helper() {} } mod inner { pub use deep::helper; } pub use inner::helper; pub fn a() { crate::helper(); }",
        );
        assert_eq!(
            reachable(&graph, "testcrate::deep::helper"),
            ["testcrate::a", "testcrate::deep::helper"]
        );
    }

    #[test]
    fn reexport_of_dependency_resolves() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "pub use dep_crate::Thing; pub fn a() { crate::Thing(); }",
            true,
            &["dep_crate"],
        );
        assert_eq!(
            reachable(&graph, "dep_crate::Thing"),
            ["testcrate::a", "dep_crate::Thing"]
        );
    }

    #[test]
    fn reexported_module_resolves() {
        let graph = lib(
            "mod inner { pub mod sub { fn helper() {} } } pub use inner::sub; pub fn a() { crate::sub::helper(); }",
        );
        assert_eq!(
            reachable(&graph, "testcrate::inner::sub::helper"),
            ["testcrate::a", "testcrate::inner::sub::helper"]
        );
    }

    #[test]
    fn unresolvable_reexport_stays_unresolved() {
        let graph = lib("pub use missing::helper; pub fn a() { crate::helper(); } fn target() {}");
        // No wrong target was guessed: `target` is never called.
        assert_eq!(graph.query("testcrate::target"), Reachability::Unreachable);
        // And the call through the dead re-export is Unknown, not
        // silently dropped.
        assert!(matches!(
            graph.query("testcrate::missing::helper"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn cyclic_reexport_stays_unresolved() {
        let graph = lib(
            "mod a { pub use crate::b::x; } mod b { pub use crate::a::x; } pub fn entry() { crate::a::x(); } fn target() {}",
        );
        assert_eq!(graph.query("testcrate::target"), Reachability::Unreachable);
        assert!(matches!(
            graph.query("testcrate::a::x"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn closure_local_call_does_not_taint() {
        let graph =
            lib("pub fn entry() { let f = |x: i32| bar(x); f(1); } fn bar(_: i32) {} fn dead() {}");
        assert_eq!(
            reachable(&graph, "testcrate::bar"),
            ["testcrate::entry", "testcrate::bar"]
        );
        // Calling the closure can only run its body, which is already
        // collected as calls of `entry`, so `dead` is unreachable.
        assert_eq!(graph.query("testcrate::dead"), Reachability::Unreachable);
    }

    #[test]
    fn reassigned_closure_stays_unknown() {
        let graph = lib(
            "pub fn entry() { let mut f = |x: i32| bar(x); f = |x: i32| baz(x); f(1); } fn bar(_: i32) {} fn baz(_: i32) {} fn dead() {}",
        );
        assert!(matches!(
            graph.query("testcrate::dead"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn fn_item_local_stays_unknown() {
        let graph = lib("pub fn entry() { let f = foo; f(1); } fn foo(_: i32) {} fn dead() {}");
        assert!(matches!(
            graph.query("testcrate::dead"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn return_type_local_resolves_to_dep() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use smallvec::SmallVec; fn make() -> SmallVec<[u8; 4]> { SmallVec::new() }
             pub fn entry() { let v = make(); v.insert_many(0, [1]); }",
            true,
            &["smallvec"],
        );
        assert_eq!(
            reachable(&graph, "smallvec::SmallVec::insert_many"),
            ["testcrate::entry", "smallvec::SmallVec::insert_many"]
        );
    }

    #[test]
    fn std_constructors_do_not_taint() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use std::path::{Path, PathBuf}; use std::sync::{Arc, Mutex}; use std::rc::Rc;
             pub fn entry() {
                 let _v = Vec::<u8>::new();
                 let _s = String::new();
                 let _p = Path::new(\"x\");
                 let _b = PathBuf::new();
                 let _a = Arc::new(1u32);
                 let _m = Mutex::new(1u32);
                 let _r = Rc::new(1u32);
             }",
            true,
            &["dep_crate"],
        );
        assert_eq!(
            graph.query("dep_crate::Thing::new"),
            Reachability::Unreachable
        );
    }

    #[test]
    fn std_is_empty_and_push_do_not_taint() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use std::path::PathBuf;
             pub fn entry(hook: &[String], mut home: PathBuf) {
                 let mut items = Vec::<u8>::new();
                 let _a = hook.is_empty();
                 let _b = items.is_empty();
                 items.push(1);
                 home.push(\"x\");
                 let mut text = String::new();
                 text.push('a');
                 text.push_str(\"b\");
             }",
            true,
            &["dep_crate"],
        );
        assert_eq!(
            graph.query("dep_crate::Thing::is_empty"),
            Reachability::Unreachable
        );
        assert_eq!(
            graph.query("dep_crate::Thing::push"),
            Reachability::Unreachable
        );
        assert_eq!(
            graph.query("dep_crate::Thing::push_str"),
            Reachability::Unreachable
        );
    }

    #[test]
    fn std_call_next_to_real_dep_call_still_reaches() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use dep_crate::Thing; pub fn entry() { let _v = Vec::<u8>::new(); Thing::new(); }",
            true,
            &["dep_crate"],
        );
        assert_eq!(
            reachable(&graph, "dep_crate::Thing::new"),
            ["testcrate::entry", "dep_crate::Thing::new"]
        );
    }

    #[test]
    fn shadowed_std_type_stays_unknown() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "struct Vec; pub fn entry() { let _v = Vec::new(); }",
            true,
            &["dep_crate"],
        );
        assert!(matches!(
            graph.query("dep_crate::Thing::new"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn shadowed_std_type_via_import_stays_unknown() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "mod foo { pub struct Vec; } use foo::Vec; pub fn entry() { let _v = Vec::new(); }",
            true,
            &["dep_crate"],
        );
        assert!(matches!(
            graph.query("dep_crate::Thing::new"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn type_alias_shadowing_std_stays_unknown() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "type Vec = u8; pub fn entry() { let _v = Vec::new(); }",
            true,
            &["dep_crate"],
        );
        assert!(matches!(
            graph.query("dep_crate::Thing::new"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn renamed_import_to_another_std_type_stays_unknown() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use std::collections::HashMap as Vec; pub fn entry() { let _v = Vec::new(); }",
            true,
            &["dep_crate"],
        );
        assert!(matches!(
            graph.query("dep_crate::Thing::new"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn generic_param_named_like_std_stays_unknown() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "pub fn entry<Vec>() { let _v = Vec::new(); }",
            true,
            &["dep_crate"],
        );
        assert!(matches!(
            graph.query("dep_crate::Thing::new"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn custom_allocator_keeps_arc_unknown() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use std::alloc::{GlobalAlloc, Layout}; use std::sync::Arc;
             struct Bump;
             unsafe impl GlobalAlloc for Bump {
                 unsafe fn alloc(&self, _layout: Layout) -> *mut u8 { std::ptr::null_mut() }
                 unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
             }
             #[global_allocator]
             static ALLOC: Bump = Bump;
             pub fn entry() { let _a = Arc::new(1u32); }",
            true,
            &["dep_crate"],
        );
        assert!(matches!(
            graph.query("dep_crate::Thing::new"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn custom_allocator_keeps_vec_new_pure() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use std::alloc::{GlobalAlloc, Layout};
             struct Bump;
             unsafe impl GlobalAlloc for Bump {
                 unsafe fn alloc(&self, _layout: Layout) -> *mut u8 { std::ptr::null_mut() }
                 unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
             }
             #[global_allocator]
             static ALLOC: Bump = Bump;
             pub fn entry() { let _v = Vec::<u8>::new(); }",
            true,
            &["dep_crate"],
        );
        assert_eq!(
            graph.query("dep_crate::Thing::new"),
            Reachability::Unreachable
        );
    }

    #[test]
    fn std_fs_functions_do_not_taint() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use std::fs; pub fn entry() { let _r = fs::read(\"x\"); let _w = fs::write(\"y\", b\"z\"); }",
            true,
            &["dep_crate"],
        );
        assert_eq!(
            graph.query("dep_crate::Thing::read"),
            Reachability::Unreachable
        );
        assert_eq!(
            graph.query("dep_crate::Thing::write"),
            Reachability::Unreachable
        );
    }

    #[test]
    fn non_std_module_named_fs_stays_unknown() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "mod foo {} use foo::fs; pub fn entry() { let _r = fs::read(\"x\"); }",
            true,
            &["dep_crate"],
        );
        assert!(matches!(
            graph.query("dep_crate::Thing::read"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn custom_allocator_keeps_fs_read_unknown_but_not_fs_write() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "use std::alloc::{GlobalAlloc, Layout}; use std::fs;
             struct Bump;
             unsafe impl GlobalAlloc for Bump {
                 unsafe fn alloc(&self, _layout: Layout) -> *mut u8 { std::ptr::null_mut() }
                 unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
             }
             #[global_allocator]
             static ALLOC: Bump = Bump;
             pub fn entry() { let _r = fs::read(\"x\"); let _w = fs::write(\"y\", b\"z\"); }",
            true,
            &["dep_crate"],
        );
        assert!(matches!(
            graph.query("dep_crate::Thing::read"),
            Reachability::Unknown { .. }
        ));
        assert_eq!(
            graph.query("dep_crate::Thing::write"),
            Reachability::Unreachable
        );
    }

    #[test]
    fn std_trim_does_not_taint() {
        let graph = CallGraph::from_source_deps(
            "testcrate",
            "pub fn entry(title: &str) { let _t = title.trim(); }",
            true,
            &["dep_crate"],
        );
        assert_eq!(
            graph.query("dep_crate::Thing::trim"),
            Reachability::Unreachable
        );
    }

    #[test]
    fn macro_method_call_on_str_local_does_not_taint() {
        let graph = lib("pub fn entry(title: &str) { m! { title.trim(); } }");
        assert_eq!(
            graph.query("testcrate::Thing::trim"),
            Reachability::Unreachable
        );
    }

    #[test]
    fn macro_method_call_on_field_stays_unknown() {
        let graph =
            lib("pub struct Holder { title: String } pub fn entry(h: Holder) { m! { h.title.trim(); } }");
        assert!(matches!(
            graph.query("testcrate::Thing::trim"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn macro_method_call_on_grouped_receiver_stays_unknown() {
        let graph = lib(
            "pub fn entry(bar: String) { m! { foo(bar).trim(); } } fn foo(_: String) -> String { String::new() }",
        );
        assert!(matches!(
            graph.query("testcrate::Thing::trim"),
            Reachability::Unknown { .. }
        ));
    }

    #[test]
    fn macro_parenthesized_callee_still_taints() {
        let graph = lib("pub fn entry() { m! { (bar)(); } } fn bar() {}");
        assert!(matches!(
            graph.query("testcrate::bar"),
            Reachability::Unknown { .. }
        ));
    }
}
