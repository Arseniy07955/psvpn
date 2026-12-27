//! Current-user profile library. Import only builds a candidate; the UI commits
//! a change to the library after `save` succeeds.
mod file;
mod subscription;
#[cfg(test)]
mod tests;
mod winhttp;

use crate::profiles::{self, Profile};
use url::Url;
use windows_sys::Win32::{
    Foundation::FILETIME, System::SystemInformation::GetSystemTimeAsFileTime,
};
use zeroize::Zeroizing;

pub use file::{load, save};

#[derive(Clone, Default)]
pub struct Store {
    pub groups: Vec<Group>,
    pub selected_link: Option<String>,
    pub adapter_id: Option<String>,
}

#[derive(Clone)]
pub struct Group {
    pub nodes: Vec<Profile>,
    pub name: String,
    pub url: Option<String>,
    pub client: u8,
    pub from_json: bool,
    pub utc_ticks: i64,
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
    import_with(text, client, subscription::download)
}

fn import_with(
    text: &str,
    client: u8,
    download: impl FnOnce(&Url, u8) -> Result<Zeroizing<String>, String>,
) -> Result<Group, String> {
    let text = text.trim().trim_start_matches('\u{feff}').trim_start();
    let web = text.split_once(':').is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")
    });
    let mut url = None;
    let mut name = None;
    let client = if web { feed_client(client.into()) } else { 0 };
    let body;
    let list = if web {
        let origin = subscription::parse_url(text)?;
        name = origin.host_str().map(str::to_owned);
        url = Some(text.to_owned());
        body = download(&origin, client)?;
        body.as_str()
    } else {
        text
    };
    let (nodes, from_json) = profiles::parse_list(list)?;
    Ok(Group {
        name: name.unwrap_or_else(|| nodes[0].name.clone()),
        nodes,
        url,
        client,
        from_json,
        utc_ticks: utc_ticks(),
    })
}
