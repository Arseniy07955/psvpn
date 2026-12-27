use crate::{
    profiles::{self, Profile},
    store::{Group, Store},
};

#[derive(Copy, Clone, PartialEq, Eq, Debug, Hash)]
pub struct Row(pub usize, pub usize);

impl Row {
    pub fn node(self, s: &Store) -> &Profile {
        &s.groups[self.0].nodes[self.1]
    }
    pub fn label(self, s: &Store) -> &str {
        let group = &s.groups[self.0];
        if group.url.is_none() && group.nodes.len() == 1 && !group.name.trim().is_empty() {
            &group.name
        } else {
            &self.node(s).name
        }
    }
    pub fn title(self, s: &Store) -> String {
        let p = self.node(s);
        let host = if p.host.contains(':') {
            format!("[{}]", p.host)
        } else {
            p.host.clone()
        };
        let protocol = if p.protocol == "HY2" {
            "Hysteria 2"
        } else {
            &p.protocol
        };
        format!("{}   ·   {protocol}   ·   {host}:{}", self.label(s), p.port)
    }
    pub fn compact(self, s: &Store) -> String {
        let node = self.node(s);
        if node.link == "socks5://127.0.0.1:2080" && self.label(s) == "Локальный прокси · Throne"
        {
            "Throne   ·   127.0.0.1:2080".into()
        } else {
            format!("{}   ·   {}", self.label(s), node.protocol)
        }
    }
}

pub fn initial() -> Result<Store, String> {
    let node = profiles::parse("socks5://127.0.0.1:2080")?;
    Ok(Store {
        selected_link: Some(node.link.clone()),
        groups: vec![Group {
            name: "Локальный прокси · Throne".into(),
            nodes: vec![node],
            url: None,
            utc_ticks: 0,
            client: 0,
            from_json: false,
        }],
        adapter_id: None,
    })
}

pub fn rows(s: &Store) -> impl Iterator<Item = Row> + '_ {
    s.groups
        .iter()
        .enumerate()
        .flat_map(|(g, group)| (0..group.nodes.len()).map(move |n| Row(g, n)))
}

pub fn active(s: &Store) -> Option<Row> {
    rows(s)
        .find(|r| Some(&r.node(s).link) == s.selected_link.as_ref())
        .or_else(|| rows(s).next())
}

pub fn filter(s: &Store, query: &str) -> Vec<Row> {
    let q = query.trim().to_lowercase();
    rows(s)
        .filter(|r| {
            q.is_empty()
                || format!(
                    "{} {} {}",
                    r.title(s),
                    s.groups[r.0].name,
                    r.node(s).protocol
                )
                .to_lowercase()
                .contains(&q)
        })
        .collect()
}

/// Prepare a replacement in memory. The caller only publishes it after a successful DPAPI write.
fn same_subscription(a: Option<&str>, b: Option<&str>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

pub fn merge(s: &mut Store, mut group: Group, alias: &str, refresh: Option<usize>) -> Row {
    let replace = refresh.or_else(|| {
        s.groups.iter().position(|g| {
            if group.url.is_some() {
                same_subscription(g.url.as_deref(), group.url.as_deref())
            } else {
                g.url.is_none()
                    && g.nodes
                        .iter()
                        .map(|p| &p.link)
                        .eq(group.nodes.iter().map(|p| &p.link))
            }
        })
    });
    if !alias.is_empty() {
        group.name = alias.into();
    } else if let Some(old) = replace {
        group.name = s.groups[old].name.clone();
    }
    let current = active(s);
    let updated = current.filter(|r| Some(r.0) == replace);
    let focus = group
        .nodes
        .iter()
        .position(|p| Some(&p.link) == s.selected_link.as_ref())
        .or_else(|| {
            let prior = updated?.node(s);
            group.nodes.iter().position(|p| {
                p.name == prior.name && p.protocol == prior.protocol && p.host == prior.host
            })
        })
        .unwrap_or(0);
    if refresh.is_none() || current.is_none() || updated.is_some() {
        s.selected_link = Some(group.nodes[focus].link.clone());
    }
    if let Some(index) = replace {
        s.groups[index] = group;
    } else {
        s.groups.insert(0, group);
    }
    Row(replace.unwrap_or(0), focus)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn updating_another_group_preserves_choice() {
        let mut s = initial().unwrap();
        let mut feed = s.groups[0].clone();
        feed.url = Some("https://example.invalid/list".into());
        feed.nodes = vec![profiles::parse("127.0.0.1:9000").unwrap()];
        merge(&mut s, feed.clone(), "Европа", None);
        assert_eq!(filter(&s, "евро"), vec![Row(0, 0)]);
        s.selected_link = Some(s.groups[1].nodes[0].link.clone());
        merge(&mut s, feed, "", Some(0));
        assert_eq!(active(&s), Some(Row(1, 0)));
        assert_eq!(s.groups[0].name, "Европа");
        assert_eq!(s.groups.len(), 2);
        let mut upper = s.groups[0].clone();
        upper.url = Some("HTTPS://EXAMPLE.INVALID/list".into());
        merge(&mut s, upper, "", None);
        assert_eq!(s.groups.len(), 2);
        assert_eq!(s.groups[0].name, "Европа");
    }
}
