//! Current-user profile library. Import only builds a candidate; the UI commits
//! a change to the library after `save` succeeds.
mod file;
mod subscription;
#[cfg(test)]
mod tests;
mod winhttp;

use crate::profiles::{self, Profile};
use serde::{Deserialize, Serialize};
use url::Url;
use windows_sys::Win32::{
    Foundation::FILETIME, System::SystemInformation::GetSystemTimeAsFileTime,
};
use zeroize::Zeroizing;

pub use file::{load, save};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Usage {
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub expire: u64,
}

impl Usage {
    pub fn parse(header: &str) -> Option<Self> {
        let mut usage = Self::default();
        let mut found = false;
        for part in header.split(';') {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            let Some(num) = value.trim().parse::<u64>().ok() else {
                continue;
            };
            match key.trim().to_ascii_lowercase().as_str() {
                "upload" => {
                    usage.upload = num;
                    found = true;
                }
                "download" => {
                    usage.download = num;
                    found = true;
                }
                "total" => {
                    usage.total = num;
                    found = true;
                }
                "expire" => {
                    usage.expire = num;
                    found = true;
                }
                _ => {}
            }
        }
        found
            .then_some(usage)
            .filter(|u| u.total > 0 || u.expire > 0 || u.upload > 0 || u.download > 0)
    }

    pub fn summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.total > 0 {
            let used = self.upload.saturating_add(self.download);
            if used >= self.total {
                parts.push("Трафик исчерпан".into());
            } else {
                parts.push(format!("Осталось {}", format_bytes(self.total - used)));
            }
        }
        if self.expire > 0 {
            if let Some(date) = format_unix_date(self.expire) {
                parts.push(format!("до {date}"));
            }
        }
        (!parts.is_empty()).then(|| parts.join(" · "))
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} ГБ", b / GB)
    } else if b >= MB {
        format!("{:.0} МБ", b / MB)
    } else {
        format!("{:.0} КБ", (b / KB).max(1.0))
    }
}

// Howard Hinnant's civil_from_days algorithm (UTC).
fn format_unix_date(secs: u64) -> Option<String> {
    if secs > 4_102_444_800 {
        return None; // > 2100-01-01
    }
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    Some(format!("{d:02}.{m:02}.{y:04}"))
}

#[derive(Clone, Default)]
pub struct Store {
    pub groups: Vec<Group>,
    pub selected_link: Option<String>,
    pub adapter_id: Option<String>,
    pub mtu_override: Option<u32>,
    pub compact: bool,
    pub favorites: Vec<String>,
    pub zapret: Option<crate::gateway::ZapretTuning>,
}

impl Store {
    pub fn add_builtin(&mut self) {
        let profile = Profile::zapret();
        self.groups.push(Group {
            name: profile.name.clone(),
            nodes: vec![profile],
            url: None,
            client: 0,
            from_json: false,
            utc_ticks: 0,
            usage: None,
        });
    }
}

#[derive(Clone)]
pub struct Group {
    pub nodes: Vec<Profile>,
    pub name: String,
    pub url: Option<String>,
    pub client: u8,
    pub from_json: bool,
    pub utc_ticks: i64,
    pub usage: Option<Usage>,
}

fn utc_ticks() -> i64 {
    // FILETIME and DateTime.Ticks both count 100 ns intervals, from 1601 and 0001 respectively.
    let mut time = FILETIME::default();
    unsafe { GetSystemTimeAsFileTime(&mut time) };
    ((time.dwHighDateTime as i64) << 32) + time.dwLowDateTime as i64 + 504_911_232_000_000_000
}

// Zero is the original request format, including for stores predating the Client field.
fn feed_client(value: i32) -> u8 {
    match value {
        1 | 2 => value as u8,
        _ => 0,
    }
}

pub fn import(text: &str, client: u8) -> Result<Group, String> {
    import_with_report(text, client).map(|(group, _)| group)
}

pub fn import_with_report(
    text: &str,
    client: u8,
) -> Result<(Group, profiles::ImportReport), String> {
    import_with_inner(text, client, subscription::download)
}

#[cfg(test)]
fn import_with(
    text: &str,
    client: u8,
    download: impl FnOnce(&Url, u8) -> Result<(Zeroizing<String>, Option<Usage>), String>,
) -> Result<Group, String> {
    import_with_inner(text, client, download).map(|(group, _)| group)
}

fn import_with_inner(
    text: &str,
    client: u8,
    download: impl FnOnce(&Url, u8) -> Result<(Zeroizing<String>, Option<Usage>), String>,
) -> Result<(Group, profiles::ImportReport), String> {
    let text = text.trim().trim_start_matches('\u{feff}').trim_start();
    let web = text.split_once(':').is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")
    });
    let mut url = None;
    let mut name = None;
    let mut usage = None;
    let client = if web { feed_client(client.into()) } else { 0 };
    let body;
    let list = if web {
        let origin = subscription::parse_url(text)?;
        name = origin.host_str().map(str::to_owned);
        url = Some(text.to_owned());
        let (content, info) = download(&origin, client)?;
        body = content;
        usage = info;
        body.as_str()
    } else {
        text
    };
    let (nodes, from_json, report) = profiles::parse_list_with_report(list)?;
    Ok((
        Group {
            name: name.unwrap_or_else(|| nodes[0].name.clone()),
            nodes,
            url,
            client,
            from_json,
            utc_ticks: utc_ticks(),
            usage,
        },
        report,
    ))
}
