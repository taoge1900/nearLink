//! The one-time authorization model.
//!
//! Product rule (`需求/需求05-干净与AI友好.md` §二): the user authorizes **once**, with the purpose
//! and scope stated plainly; after that, repairs proceed silently. If the user declines, the
//! request is not repeated.
//!
//! The mechanism is deliberately boring: a token file written only after an interactive consent
//! step that this crate does not perform on its own. Nothing here can grant itself authority —
//! [`Authorization::grant`] is called by the CLI's explicit consent path, not by the API surface.
//! An assistant calling `POST /api/v1/actions` without a token gets a refusal, and that refusal
//! is the intended behaviour rather than an error to be worked around.

use serde::{Deserialize, Serialize};
use std::{fs::File, io::{self, Read, Write}, path::{Path, PathBuf}};

/// Actions that change the machine. The whitelist is closed: anything not listed is refused.
pub const PRIVILEGED_ACTIONS: &[&str] = &["add_firewall_rule", "enable_upnp_client", "restart_network_service"];

/// HTTP operations with a separate, explicitly granted scope.
pub const HTTP_SCOPES: &[&str] = &["write_strategy", "try_connect"];

/// Operations that only observe — whether exposed as an MCP tool or as an HTTP action.
/// Never require authorization.
pub const READ_ONLY_ACTIONS: &[&str] = &[
    "test_connection",
    "diagnose_network",
    "get_network_stats",
];

/// A stored user authorization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Authorization {
    /// Opaque token presented with each privileged call.
    pub token: String,
    /// When consent was given (RFC 3339, seconds precision).
    pub granted_at: String,
    /// Which of [`PRIVILEGED_ACTIONS`] this authorization covers.
    pub actions: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredGrant {
    version: u8,
    #[serde(flatten)]
    grant: Authorization,
}

/// Where the authorization lives.
///
/// A user-scoped file rather than a registry key or a system service: an authorization the user
/// cannot find is an authorization the user cannot revoke, and revocability is the point.
///
/// It sits in the same product directory as the strategy files, so a host (NearDesk) that embeds
/// this surface exposes one data directory to the user, not two.
pub fn store_path() -> PathBuf {
    nearlink_strategy::data_dir().join("authorization.json")
}

impl Authorization {
    /// Records consent. Called only from the interactive consent path.
    ///
    /// `actions` is filtered against [`PRIVILEGED_ACTIONS`]: consent to one class of change is not
    /// consent to every class, and a caller that passes an unknown action gets it dropped rather
    /// than stored.
    pub fn grant(actions: &[&str]) -> std::io::Result<Self> {
        Self::grant_at(&store_path(), actions)
    }

    fn grant_at(path: &Path, actions: &[&str]) -> io::Result<Self> {
        let allowed: Vec<String> = actions
            .iter()
            .filter(|a| PRIVILEGED_ACTIONS.contains(a) || HTTP_SCOPES.contains(a))
            .map(|a| (*a).to_string())
            .collect();
        let auth = Self {
            token: new_token()?,
            granted_at: crate::diagnosis::now_iso8601(),
            actions: allowed,
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let temp = path.with_extension(format!("{}.tmp", new_token()?));
        let mut file = private_file(&temp)?;
        let result = (|| -> io::Result<()> {
            serde_json::to_writer_pretty(&mut file, &StoredGrant { version: 2, grant: auth.clone() })?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temp, path)
        })();
        if result.is_err() { let _ = std::fs::remove_file(temp); }
        result?;
        Ok(auth)
    }

    /// Loads a stored authorization, if any.
    ///
    /// A malformed or unreadable file is treated as *no authorization* rather than an error:
    /// failing closed is the only safe direction here.
    pub fn load() -> Option<Self> {
        Self::load_at(&store_path())
    }

    fn load_at(path: &Path) -> Option<Self> {
        let mut raw = Vec::new();
        File::open(path).ok()?.take(16_385).read_to_end(&mut raw).ok()?;
        if raw.len() > 16_384 { return None; }
        // Legacy grants could be read using the enclosing directory's inherited ACL.
        // Only a fresh interactive grant may issue its replacement credential.
        let stored: StoredGrant = serde_json::from_slice(&raw).ok()?;
        (stored.version == 2 && stored.grant.token.len() == 64
            && stored.grant.token.bytes().all(|b| b.is_ascii_hexdigit())).then_some(stored.grant)
    }

    /// Removes the stored authorization.
    pub fn revoke() -> std::io::Result<()> {
        match std::fs::remove_file(store_path()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Whether this authorization covers `action`.
    ///
    /// Read-only actions are always permitted; privileged ones must be listed explicitly.
    pub fn permits(&self, action: &str) -> bool {
        if READ_ONLY_ACTIONS.contains(&action) {
            return true;
        }
        (PRIVILEGED_ACTIONS.contains(&action) || HTTP_SCOPES.contains(&action))
            && self.actions.iter().any(|a| a == action)
    }
}

/// Checks a presented token against stored consent.
///
/// `None` — no authorization stored — is a refusal, not a prompt to ask the user to create one.
pub fn check(action: &str, presented: Option<&str>) -> bool {
    if READ_ONLY_ACTIONS.contains(&action) {
        return true;
    }
    let Some(stored) = Authorization::load() else {
        return false;
    };
    match presented {
        Some(t) => constant_time_eq(t.as_bytes(), stored.token.as_bytes()) && stored.permits(action),
        None => false,
    }
}

/// Compares without an early exit, so that a token cannot be recovered by timing a rejection.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn new_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(unix)]
fn private_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    File::options().write(true).create_new(true).mode(0o600).open(path)
}

#[cfg(windows)]
fn current_user_sid() -> io::Result<String> {
    use std::{mem::size_of, os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle}, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, LocalFree},
        Security::{Authorization::ConvertSidToStringSidW, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut needed = 0;
        GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut needed);
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed < size_of::<TOKEN_USER>() as u32 {
            return Err(error);
        }
        let mut storage = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let data = storage.as_mut_ptr().cast();
        if GetTokenInformation(token.as_raw_handle(), TokenUser, data, needed, &mut needed) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut sid = null_mut();
        if ConvertSidToStringSidW((*data.cast::<TOKEN_USER>()).User.Sid, &mut sid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0;
        while *sid.add(len) != 0 { len += 1; }
        let result = String::from_utf16(std::slice::from_raw_parts(sid, len));
        LocalFree(sid.cast());
        result.map_err(io::Error::other)
    }
}

#[cfg(windows)]
fn private_file(path: &Path) -> io::Result<File> {
    use std::{os::windows::{ffi::OsStrExt, io::FromRawHandle}, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
        Security::{Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1}, SECURITY_ATTRIBUTES},
        Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL},
    };
    let dacl: Vec<_> = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})", current_user_sid()?)
        .encode_utf16().chain(Some(0)).collect();
    let path: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut descriptor = null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(dacl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor, bInheritHandle: 0,
    };
    let handle = unsafe { CreateFileW(path.as_ptr(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut()) };
    let file = if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_handle(handle) })
    };
    unsafe { LocalFree(descriptor) };
    file
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn grant_dacl_names_the_user_system_and_administrators() {
        let path = std::env::temp_dir().join(format!("nearlink-acl-{}.json", new_token().unwrap()));
        drop(private_file(&path).unwrap());
        let check = r#"
            $ErrorActionPreference = 'Stop'
            $acl = Get-Acl -LiteralPath $env:NEARLINK_ACL_FIXTURE
            $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $allowed = @($sid, 'S-1-5-18', 'S-1-5-32-544') | Sort-Object -Unique
            $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
            $actual = @($rules | ForEach-Object {
                if ($_.IsInherited -or $_.AccessControlType -ne 'Allow' -or
                    $_.FileSystemRights -ne 'FullControl') { throw 'unexpected access rule' }
                $_.IdentityReference.Value
            }) | Sort-Object -Unique
            if (!$acl.AreAccessRulesProtected -or (Compare-Object $allowed $actual)) { exit 1 }
        "#;
        let ps = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let status = std::process::Command::new(ps).args(["-NoProfile", "-NonInteractive", "-Command", check])
            .env("NEARLINK_ACL_FIXTURE", &path).status().unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(status.success(), "unexpected grant DACL");
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires a Windows administrator"]
    fn elevated_grant_is_readable_with_the_same_users_limited_token() {
        use std::{mem::size_of_val, os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle}, ptr::null_mut};
        use windows_sys::Win32::{Security::{CheckTokenMembership, CreateRestrictedToken, CreateWellKnownSid,
            GetTokenInformation, ImpersonateLoggedOnUser, RevertToSelf, TokenElevationType, TokenElevationTypeFull,
            TokenLinkedToken, WinBuiltinAdministratorsSid, DISABLE_MAX_PRIVILEGE, LUA_TOKEN,
            SID_AND_ATTRIBUTES, TOKEN_DUPLICATE, TOKEN_LINKED_TOKEN, TOKEN_QUERY},
            System::Threading::{GetCurrentProcess, OpenProcessToken}};
        let path = std::env::temp_dir().join(format!("nearlink-split-{}.json", new_token().unwrap()));
        let grant = Authorization::grant_at(&path, &["try_connect"]).unwrap();
        let loaded = unsafe {
            let mut token = null_mut();
            assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut token), 0);
            let token = OwnedHandle::from_raw_handle(token);
            let mut kind = 0i32;
            let mut len = 0;
            assert_ne!(GetTokenInformation(token.as_raw_handle(), TokenElevationType,
                (&mut kind as *mut i32).cast(), size_of_val(&kind) as _, &mut len), 0);
            let mut sid = [0usize; 20];
            let mut sid_len = size_of_val(&sid) as u32;
            let admin = sid.as_mut_ptr().cast();
            assert_ne!(CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), admin, &mut sid_len), 0);
            let mut is_admin = 0;
            assert_ne!(CheckTokenMembership(null_mut(), admin, &mut is_admin), 0);
            assert_ne!(is_admin, 0, "fixture writer must be an administrator");
            let limited = if kind == TokenElevationTypeFull {
                eprintln!("fixture reader: Windows UAC linked token");
                let mut linked = TOKEN_LINKED_TOKEN { LinkedToken: null_mut() };
                assert_ne!(GetTokenInformation(token.as_raw_handle(), TokenLinkedToken,
                    (&mut linked as *mut TOKEN_LINKED_TOKEN).cast(), size_of_val(&linked) as _, &mut len), 0);
                OwnedHandle::from_raw_handle(linked.LinkedToken)
            } else {
                // Accounts with UAC splitting disabled have no linked token.
                eprintln!("fixture reader: restricted token");
                let deny_admin = SID_AND_ATTRIBUTES { Sid: admin, Attributes: 0 };
                let mut restricted = null_mut();
                assert_ne!(CreateRestrictedToken(token.as_raw_handle(), LUA_TOKEN | DISABLE_MAX_PRIVILEGE,
                    1, &deny_admin, 0, null_mut(), 0, null_mut(), &mut restricted), 0);
                OwnedHandle::from_raw_handle(restricted)
            };
            assert_ne!(ImpersonateLoggedOnUser(limited.as_raw_handle()), 0);
            let checked = CheckTokenMembership(null_mut(), admin, &mut is_admin);
            let read = Authorization::load_at(&path);
            assert_ne!(RevertToSelf(), 0);
            assert_ne!(checked, 0);
            assert_eq!(is_admin, 0, "fixture reader must be unelevated");
            read
        };
        std::fs::remove_file(&path).unwrap();
        assert!(loaded.is_some_and(|read| read.token == grant.token && read.permits("try_connect")));
    }

    #[test]
    fn read_only_actions_never_need_authorization() {
        assert!(check("test_connection", None));
    }

    #[test]
    fn privileged_action_without_token_is_refused() {
        // Deliberately does not create an authorization: the refusal path is the behaviour under
        // test, and it must not depend on the state of the developer's own machine.
        assert!(!check("add_firewall_rule", None));
        assert!(!check("add_firewall_rule", Some("not-the-token")));
    }

    #[test]
    fn permits_only_lists_granted_actions() {
        let auth = Authorization {
            token: "t".into(),
            granted_at: "2026-01-01T00:00:00Z".into(),
            actions: vec!["enable_upnp_client".into()],
        };
        assert!(auth.permits("enable_upnp_client"));
        assert!(!auth.permits("add_firewall_rule"), "consent is per-action, not blanket");
        assert!(auth.permits("test_connection"));
    }

    #[test]
    fn tokens_are_not_repeated() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn replacing_legacy_and_current_grants_keeps_scopes_separate() {
        let dir = std::env::temp_dir().join(format!("nearlink-grant-{}", new_token().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("authorization.json");
        let old = Authorization { token: new_token().unwrap(), granted_at: "old".into(), actions: vec!["try_connect".into()] };
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        assert!(Authorization::load_at(&path).is_none());
        let first = Authorization::grant_at(&path, &["try_connect"]).unwrap();
        let loaded = Authorization::load_at(&path).unwrap();
        assert!(constant_time_eq(loaded.token.as_bytes(), first.token.as_bytes()));
        assert!(loaded.permits("try_connect"));
        assert!(!loaded.permits("write_strategy"));
        let next = Authorization::grant_at(&path, &["write_strategy", "unknown"]).unwrap();
        let loaded = Authorization::load_at(&path).unwrap();
        assert!(!constant_time_eq(first.token.as_bytes(), next.token.as_bytes()));
        assert!(loaded.permits("write_strategy"));
        assert!(!loaded.permits("try_connect"));
        assert!(!loaded.permits("unknown"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn constant_time_eq_matches_normal_equality() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
