use super::{feed_client, profiles, subscription::parse_url, Group, Store, Usage};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{GetLastError, LocalFree, ERROR_FILE_NOT_FOUND},
    Security::Cryptography::*,
    Storage::FileSystem::*,
};
use zeroize::{Zeroize, Zeroizing};

const MAX_FILE: usize = 16 * 1024 * 1024;
const MAX_TICKS: i64 = 3_155_378_975_999_999_999;
const ENTROPY: &[u8] = b"PSVPN profiles v1";
const LOAD_ERROR: &str = "Не удалось открыть профили. Проверьте доступ к файлу и учётную запись Windows. Возможно, файл повреждён.";
const SAVE_ERROR: &str = "Не удалось сохранить профили. Проверьте доступ к папке PSVPN, размер списка и свободное место на диске.";

// The wire format matches System.Text.Json. Derived profile fields never go to disk.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SavedStore {
    groups: Vec<SavedGroup>,
    selected_link: Option<String>,
    adapter_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mtu_override: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    compact: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    favorites: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zapret: Option<crate::gateway::ZapretTuning>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SavedGroup {
    name: Option<String>,
    url: Option<String>,
    links: Vec<String>,
    #[serde(default)]
    utc_ticks: i64,
    #[serde(default)]
    client: i32,
    #[serde(default)]
    from_json: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    usage: Option<Usage>,
}

fn path() -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    root.is_absolute()
        .then(|| root.join("PSVPN").join("profiles.dat"))
}

pub fn load() -> Result<Store, String> {
    load_from(&path().ok_or(LOAD_ERROR)?).map_err(|_| LOAD_ERROR.to_owned())
}

pub fn save(store: &Store) -> Result<(), String> {
    save_to(&path().ok_or(SAVE_ERROR)?, store).map_err(|_| SAVE_ERROR.to_owned())
}

fn validate(url: Option<&str>, count: usize, ticks: i64) -> io::Result<()> {
    if count == 0 || !(0..=MAX_TICKS).contains(&ticks) || url.is_some_and(|s| parse_url(s).is_err())
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn checked_link(link: &str) -> io::Result<profiles::Profile> {
    profiles::parse(link).map_err(|_| io::ErrorKind::InvalidData.into())
}

pub(super) fn load_from(path: &Path) -> io::Result<Store> {
    let mut input = match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Store::default()),
        Err(err) => return Err(err),
    };
    let len = input.metadata()?.len();
    if !(1..=MAX_FILE as u64).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut encrypted = vec![0; len as usize];
    input.read_exact(&mut encrypted)?;
    let plain = dpapi(&encrypted, false)?;
    let data: SavedStore = serde_json::from_slice(&plain)?;
    drop(plain);
    let mut groups = Vec::with_capacity(data.groups.len());
    for group in data.groups {
        validate(group.url.as_deref(), group.links.len(), group.utc_ticks)?;
        let nodes = group
            .links
            .iter()
            .map(|link| checked_link(link))
            .collect::<io::Result<_>>()?;
        groups.push(Group {
            nodes,
            name: group.name.unwrap_or_default(),
            url: group.url,
            client: feed_client(group.client),
            from_json: group.from_json,
            utc_ticks: group.utc_ticks,
            usage: group.usage,
        });
    }
    let mtu_override = data.mtu_override.filter(|m| (1280..=1400).contains(m));
    Ok(Store {
        groups,
        selected_link: data.selected_link,
        adapter_id: data.adapter_id,
        mtu_override,
        compact: data.compact,
        favorites: data.favorites,
        zapret: data
            .zapret
            .filter(|z| z.region < crate::gateway::REGIONS.len()),
    })
}

pub(super) fn save_to(path: &Path, store: &Store) -> io::Result<()> {
    let mut groups = Vec::with_capacity(store.groups.len());
    for group in &store.groups {
        if matches!(group.nodes.as_slice(), [node] if node.is_zapret()) && group.url.is_none() {
            continue;
        }
        validate(group.url.as_deref(), group.nodes.len(), group.utc_ticks)?;
        // Reject corrupt input before replacing a readable library.
        let links = group
            .nodes
            .iter()
            .map(|n| checked_link(&n.link).map(|p| p.link))
            .collect::<io::Result<_>>()?;
        groups.push(SavedGroup {
            name: Some(group.name.clone()),
            url: group.url.clone(),
            links,
            utc_ticks: group.utc_ticks,
            client: group.client.into(),
            from_json: group.from_json,
            usage: group.usage.clone(),
        });
    }
    let data = SavedStore {
        groups,
        selected_link: store.selected_link.clone(),
        adapter_id: store.adapter_id.clone(),
        mtu_override: store.mtu_override.filter(|m| (1280..=1400).contains(m)),
        compact: store.compact,
        favorites: store.favorites.clone(),
        zapret: store.zapret,
    };
    let plain = Zeroizing::new(serde_json::to_vec(&data)?);
    let encrypted = dpapi(&plain, true)?;
    drop(plain);
    write_atomic(path, &encrypted)
}

// No CRYPTPROTECT_LOCAL_MACHINE: DPAPI binds the file to the current Windows user.
pub(super) fn dpapi(input: &[u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    if !(1..=MAX_FILE).contains(&input.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let blob = |s: &[u8]| CRYPT_INTEGER_BLOB {
        cbData: s.len() as u32,
        pbData: s.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let flags = CRYPTPROTECT_UI_FORBIDDEN;
    // Both input blobs are read-only and valid for the duration of the synchronous call.
    unsafe {
        let ok = if protect {
            CryptProtectData(
                &blob(input),
                null(),
                &blob(ENTROPY),
                null(),
                null(),
                flags,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &blob(input),
                null_mut(),
                &blob(ENTROPY),
                null(),
                null(),
                flags,
                &mut output,
            )
        };
        if ok == 0 || output.pbData.is_null() {
            return Err(io::Error::last_os_error());
        }
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = (1..=MAX_FILE)
            .contains(&bytes.len())
            .then(|| Zeroizing::new(bytes.to_vec()));
        bytes.zeroize();
        LocalFree(output.pbData.cast());
        result.ok_or_else(|| io::ErrorKind::InvalidData.into())
    }
}

pub(super) fn random_id() -> io::Result<u128> {
    let mut id = [0; 16];
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            id.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(u128::from_ne_bytes(id))
}

fn write_atomic(path: &Path, encrypted: &[u8]) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{:032x}.tmp", random_id()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(&tmp)?;
    let result = file.write_all(encrypted).and_then(|_| file.sync_all());
    drop(file);
    let result = result.and_then(|_| replace(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn replace(tmp: &Path, path: &Path) -> io::Result<()> {
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let (tmp, path) = (wide(tmp), wide(path));
    // Preserve the destination ACL. On first save use a non-overwriting rename.
    unsafe {
        if ReplaceFileW(path.as_ptr(), tmp.as_ptr(), null(), 0, null(), null()) == 0
            && (GetLastError() != ERROR_FILE_NOT_FOUND
                || MoveFileExW(tmp.as_ptr(), path.as_ptr(), MOVEFILE_WRITE_THROUGH) == 0)
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
