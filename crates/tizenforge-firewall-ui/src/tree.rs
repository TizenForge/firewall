//! The packages of the TV as a tree of their names.
use std::collections::{BTreeMap, BTreeSet};

/// The packages that share no name with another one. No package can have this ID.
pub const OTHERS: &str = "@others";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// A package ID, a pattern, or `OTHERS`.
    pub id: String,
    pub depth: usize,
    /// The length of the start that the row above it already shows.
    pub shared: usize,
    /// The packages below a pattern. Empty for a package.
    pub members: Vec<String>,
    pub open: bool,
}

impl Node {
    pub fn leaf(id: &str, depth: usize, shared: usize) -> Node {
        Node { id: id.into(), depth, shared, members: Vec::new(), open: false }
    }

    pub fn is_group(&self) -> bool {
        !self.members.is_empty()
    }
}

/// The open names. Each one has the packages that were important when the user opened it. These come first, and they
/// keep their place when their state changes.
pub type Open = BTreeMap<String, BTreeSet<String>>;

/// The rows of the tree with the content of the open names.
pub fn rows(ids: &BTreeSet<&str>, open: &Open) -> Vec<Node> {
    // `com.*` is too wide for a rule, so the first names have two parts.
    let first = |id: &str| id.match_indices('.').nth(1).map(|(at, _)| at + 1);
    let (groups, others) = split(ids, first);
    let mut rows = Vec::new();
    for (name, members) in groups {
        add(&mut rows, format!("{name}*"), &members, 0, 0, open);
    }
    if !others.is_empty() {
        let first = open.get(OTHERS);
        rows.push(Node { id: OTHERS.into(), depth: 0, shared: 0, members: strings(&others), open: first.is_some() });
        rows.extend(first.into_iter().flat_map(|first| leaves(&others, first, 1, 0)));
    }
    rows
}

fn strings(ids: &BTreeSet<&str>) -> Vec<String> {
    ids.iter().map(|id| id.to_string()).collect()
}

/// The names that two or more packages share, and the packages without such a name.
fn split<'a>(ids: &BTreeSet<&'a str>, end: impl Fn(&str) -> Option<usize>) -> (BTreeMap<&'a str, BTreeSet<&'a str>>, BTreeSet<&'a str>) {
    let mut groups: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for &id in ids {
        if let Some(end) = end(id) {
            groups.entry(&id[..end]).or_default().insert(id);
        }
    }
    groups.retain(|_, members| members.len() > 1);
    let rest = ids.iter().copied().filter(|id| !groups.values().any(|members| members.contains(id))).collect();
    (groups, rest)
}

fn add(rows: &mut Vec<Node>, id: String, members: &BTreeSet<&str>, depth: usize, shared: usize, open: &Open) {
    let start = id.len() - 1;
    let first = open.get(&id);
    rows.push(Node { id, depth, shared, members: strings(members), open: first.is_some() });
    let Some(first) = first else { return };
    let (groups, rest) = split(members, |id| id[start..].find('.').map(|at| start + at + 1));
    let (important, rest): (Vec<_>, Vec<_>) = rest.into_iter().partition(|id| first.contains(*id));
    rows.extend(important.iter().map(|id| Node::leaf(id, depth + 1, start)));
    for (name, members) in groups {
        add(rows, format!("{name}*"), &members, depth + 1, start, open);
    }
    rows.extend(leaves(&rest.into_iter().collect(), first, depth + 1, start));
}

fn leaves(ids: &BTreeSet<&str>, first: &BTreeSet<String>, depth: usize, shared: usize) -> Vec<Node> {
    let mut ids: Vec<&str> = ids.iter().copied().collect();
    ids.sort_by_cached_key(|id| (!first.contains(*id), id.to_lowercase()));
    ids.into_iter().map(|id| Node::leaf(id, depth, shared)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> BTreeSet<&'static str> {
        [
            "com.samsung.tv.store",
            "com.samsung.tv.Aria",
            "com.samsung.tv.cobalt",
            "com.samsung.tv.coba.home",
            "com.samsung.tv.coba.search",
            "com.samsung.tv.wizard",
            "com.samsung.tv.wizard.hotplug",
            "com.samsung.hitcomp",
            "org.tizen.one",
            "org.other.two",
            "NetflixTv",
        ]
        .into()
    }

    fn shown(open: &Open) -> Vec<(usize, String, usize)> {
        rows(&ids(), open).into_iter().map(|node| (node.depth, node.id, node.members.len())).collect()
    }

    fn row(depth: usize, id: &str, members: usize) -> (usize, String, usize) {
        (depth, id.into(), members)
    }

    #[test]
    fn the_closed_tree_has_the_shared_names() {
        assert_eq!(shown(&Open::new()), [row(0, "com.samsung.*", 8), row(0, OTHERS, 3)]);
    }

    #[test]
    fn an_open_name_has_its_important_packages_first() {
        let open =
            Open::from([("com.samsung.*".into(), BTreeSet::new()), ("com.samsung.tv.*".into(), ["com.samsung.tv.store".into()].into())]);
        assert_eq!(
            shown(&open),
            [
                row(0, "com.samsung.*", 8),
                row(1, "com.samsung.tv.*", 7),
                row(2, "com.samsung.tv.store", 0),
                row(2, "com.samsung.tv.coba.*", 2),
                row(2, "com.samsung.tv.Aria", 0),
                row(2, "com.samsung.tv.cobalt", 0),
                row(2, "com.samsung.tv.wizard", 0),
                row(2, "com.samsung.tv.wizard.hotplug", 0),
                row(1, "com.samsung.hitcomp", 0),
                row(0, OTHERS, 3),
            ]
        );
    }

    #[test]
    fn each_package_is_in_the_tree_once() {
        let mut open = Open::from([(OTHERS.into(), BTreeSet::new())]);
        loop {
            let groups: Vec<_> = rows(&ids(), &open).into_iter().filter(|node| node.is_group() && !node.open).collect();
            if groups.is_empty() {
                break;
            }
            open.extend(groups.into_iter().map(|node| (node.id, BTreeSet::new())));
        }
        let mut leaves: Vec<String> = rows(&ids(), &open).into_iter().filter(|node| !node.is_group()).map(|node| node.id).collect();
        leaves.sort();
        assert_eq!(leaves, strings(&ids()));
    }
}
