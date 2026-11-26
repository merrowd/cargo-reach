//! Call graph tests against a small fixture crate.

use std::path::Path;

use cargo_reach::graph::{CallGraph, Reachability};

#[test]
fn fixture_graph_queries() {
    let manifest = Path::new("tests/fixtures/graph-crate/Cargo.toml");
    let graph = CallGraph::build(manifest).unwrap();

    assert_eq!(
        graph.query("graph_crate::reachable_target"),
        Reachability::Reachable {
            chain: vec![
                "graph_crate::entry".to_owned(),
                "graph_crate::helper".to_owned(),
                "graph_crate::reachable_target".to_owned(),
            ],
        }
    );
    assert_eq!(graph.query("graph_crate::dead"), Reachability::Unreachable);
    assert!(matches!(
        graph.query("graph_crate::Cat::speak"),
        Reachability::Unknown { .. }
    ));
    assert!(matches!(
        graph.query("graph_crate::Dog::speak"),
        Reachability::Unknown { .. }
    ));
    assert!(matches!(
        graph.query("graph_crate::nope"),
        Reachability::Unknown { .. }
    ));
}
