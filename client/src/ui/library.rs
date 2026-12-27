use crate::{
    profiles::{self, Profile},
    store::{Group, Store},
};

#[derive(Copy, Clone, PartialEq, Eq, Debug, Hash)]
pub struct Row(pub usize, pub usize);

fn is_regional_indicator(c: char) -> bool {
    ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)
}

fn pretty_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if is_regional_indicator(c) {
            if let Some(&next) = chars.peek() {
                if is_regional_indicator(next) {
                    out.push(chars.next().unwrap());
                    if let Some(&after) = chars.peek() {
                        if !after.is_whitespace() && !is_regional_indicator(after) {
                            out.push(' ');
                        }
                    }
                }
            }
        }
    }
    out
}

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
        if p.is_zapret() {
            return format!("{}   ·   Без VPN и подписки", p.name);
        }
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
        format!(
            "{}   ·   {protocol}   ·   {host}:{}",
            pretty_label(self.label(s)),
            p.port
        )
    }
    pub fn compact(self, s: &Store) -> String {
        let node = self.node(s);
        if node.is_zapret() {
            return format!("{}   ·   Без VPN", node.name);
        }
        if node.link == "socks5://127.0.0.1:2080" && self.label(s) == "Локальный прокси · Throne"
        {
            "Throne   ·   127.0.0.1:2080".into()
        } else {
            format!("{}   ·   {}", pretty_label(self.label(s)), node.protocol)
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
            usage: None,
        }],
        adapter_id: None,
        mtu_override: None,
        compact: false,
        favorites: vec![],
        zapret: None,
    })
}

pub fn is_favorite(s: &Store, row: Row) -> bool {
    let link = &row.node(s).link;
    s.favorites.iter().any(|f| f == link)
}

pub fn toggle_favorite(s: &mut Store, row: Row) -> bool {
    let link = row.node(s).link.clone();
    if let Some(pos) = s.favorites.iter().position(|f| f == &link) {
        s.favorites.remove(pos);
        false
    } else {
        s.favorites.push(link);
        true
    }
}

pub fn remove_node(s: &mut Store, row: Row) -> bool {
    let removed_link = row.node(s).link.clone();
    s.favorites.retain(|f| f != &removed_link);
    let group_removed = if s.groups[row.0].nodes.len() <= 1 {
        s.groups.remove(row.0);
        true
    } else {
        s.groups[row.0].nodes.remove(row.1);
        false
    };
    if s.selected_link.as_deref() == Some(removed_link.as_str()) {
        s.selected_link = active(s).map(|r| r.node(s).link.clone());
    }
    group_removed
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
        // Deleting the last VPN or refreshing a feed must not opt into direct Internet.
        .or_else(|| rows(s).find(|r| !r.node(s).is_zapret()))
}

pub fn filter(s: &Store, query: &str) -> Vec<Row> {
    let q = query.trim().to_lowercase();
    let mut list: Vec<Row> = rows(s)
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
        .collect();
    list.sort_by_key(|&r| (!is_favorite(s, r), !r.node(s).is_zapret()));
    list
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
    fn builtin_is_searchable_but_never_a_fallback() {
        let mut s = initial().unwrap();
        s.add_builtin();
        assert_eq!(active(&s), Some(Row(0, 0)));
        assert_eq!(filter(&s, "ZaPrEt"), vec![Row(1, 0)]);
        assert!(!Row(1, 0).title(&s).contains(":0"));
        remove_node(&mut s, Row(0, 0));
        assert_eq!(active(&s), None);
        s.selected_link = Some(Profile::zapret().link);
        assert_eq!(active(&s), Some(Row(0, 0)));
    }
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
        let row = Row(0, 0);
        assert!(toggle_favorite(&mut s, row));
        assert!(is_favorite(&s, row));
        let ordered = filter(&s, "");
        assert_eq!(ordered[0], row);
        assert!(!toggle_favorite(&mut s, row));
        assert!(remove_node(&mut s, row));
        assert_eq!(s.groups.len(), 1);
        assert_eq!(pretty_label("🇷🇺Москва 4"), "🇷🇺 Москва 4");
        assert_eq!(pretty_label("🇪🇺⚡Авто"), "🇪🇺 ⚡Авто");
        assert_eq!(pretty_label("🇷🇺 Москва 4"), "🇷🇺 Москва 4");
    }
}
