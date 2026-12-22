//! Where `wintun.dll` may be loaded from, and what makes a file or
//! directory safe to load it from: the rules of yip's `yip-windows`
//! (femboyisp/yip#548, `dll.rs` and `device.rs`), carried over so the
//! client and yipd load Wintun the same way. A DLL loaded from a place an
//! ordinary user can write runs that user's code in this process.
//!
//! - Never by bare name (the DLL search order includes the current
//!   directory and `PATH`): only an absolute local path, next to the
//!   executable by default, or one an administrator configured.
//! - The file is opened **once** (`FILE_SHARE_READ` only, so it cannot be
//!   written, renamed or deleted while open; `FILE_FLAG_OPEN_REPARSE_POINT`,
//!   and a reparse point is refused), and everything is checked on that
//!   handle: its owner and DACL, its Authenticode signature (signer
//!   [`WINTUN_SIGNER`], issued by [`WINTUN_ISSUER`]), and its real path
//!   (`GetFinalPathNameByHandleW`), which is what gets loaded, while the
//!   handle is still open. Nothing is looked up by name twice.
//! - The DLL and its directory must be owned by LocalSystem,
//!   Administrators or TrustedInstaller, and grant no write access to
//!   anyone else ([`check_admin_only`]): with
//!   `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`, a file added to that directory
//!   could be loaded too.
//! - Every directory above it, up to the volume root, must be no junction
//!   or symlink, owned by an administrator, and grant nobody else the
//!   rights to rename or replace what it holds ([`check_ancestor`]).
//!   Adding entries is allowed there: `C:\` lets Authenticated Users create
//!   folders, which cannot replace an existing one.
//! - Call `harden_dll_search` (Windows) early, as the app does in `run`,
//!   so everything else the process loads by name comes from System32
//!   only, never the current directory, the executable's directory or
//!   `PATH`.
//!
//! The decisions are plain functions, built and tested everywhere.

use std::path::{Path, PathBuf};

use crate::control::{ADMINISTRATORS_SID, LOCAL_SYSTEM_SID};

/// `NT SERVICE\TrustedInstaller`, which owns system files.
pub const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// The file name looked for next to the executable.
pub const WINTUN_DLL: &str = "wintun.dll";

/// The publisher whose signature `wintun.dll` must carry.
pub const WINTUN_SIGNER: &str = "WireGuard LLC";

/// The certificate authority that issued [`WINTUN_SIGNER`]'s certificate.
pub const WINTUN_ISSUER: &str = "DigiCert EV Code Signing CA (SHA2)";

/// Rights on a directory above the DLL's that would let a holder rename
/// or replace what it holds, or take the directory over.
pub const RENAME_RIGHTS: u32 = 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000; // GENERIC_ALL

/// `FILE_ATTRIBUTE_REPARSE_POINT`: a junction, symlink or other reparse
/// point.
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// The signature must be by [`WINTUN_SIGNER`], issued by [`WINTUN_ISSUER`].
pub fn check_signer(what: &Path, subject: &str, issuer: &str) -> Result<(), String> {
    if subject != WINTUN_SIGNER {
        return Err(format!(
            "{} is signed by {subject:?}, not {WINTUN_SIGNER:?}",
            what.display()
        ));
    }
    if issuer != WINTUN_ISSUER {
        return Err(format!(
            "{}'s signer certificate is issued by {issuer:?}, not {WINTUN_ISSUER:?}",
            what.display()
        ));
    }
    Ok(())
}

/// Refuse a reparse point (junction, symlink) by its attributes.
pub fn check_not_reparse(what: &Path, attributes: u32) -> Result<(), String> {
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!("{} is a junction or symbolic link", what.display()));
    }
    Ok(())
}

/// The path `GetFinalPathNameByHandleW` gave (`\\?\C:\...`), as a plain
/// local path to load; a network (`\\?\UNC\...`) or other path is refused.
pub fn final_path_for_load(final_path: &str) -> Result<PathBuf, String> {
    let rest = final_path
        .strip_prefix(r"\\?\")
        .ok_or_else(|| format!("unexpected final path {final_path:?}"))?;
    let b = rest.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || &b[1..3] != b":\\" {
        return Err(format!(
            "{final_path}: wintun.dll is loaded only from a local drive"
        ));
    }
    Ok(PathBuf::from(rest))
}

/// The directories above `dir` (not `dir` itself), nearest first, up to
/// the volume root.
pub fn ancestors_above(dir: &Path) -> Vec<PathBuf> {
    dir.ancestors().skip(1).map(Path::to_path_buf).collect()
}

/// The environment variable that may name `wintun.dll` elsewhere.
pub const WINTUN_DLL_ENV: &str = "YIP_WINTUN_DLL";

/// The DLL to load: `configured` if given (absolute, local), else
/// `wintun.dll` next to `exe` (which must be absolute too).
pub fn wintun_path(configured: Option<&Path>, exe: &Path) -> Result<PathBuf, String> {
    if let Some(path) = configured {
        check_local_absolute(path)?;
        return Ok(path.to_path_buf());
    }
    check_local_absolute(exe)?;
    let dir = exe
        .parent()
        .ok_or_else(|| format!("{} has no directory", exe.display()))?;
    Ok(dir.join(WINTUN_DLL))
}

/// Refuse a relative path (searched for, or relative to the working
/// directory) and a network path (`\\server\share`, `//server/share`).
fn check_local_absolute(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!(
            "{}: wintun.dll is loaded only from an absolute path",
            path.display()
        ));
    }
    let s = path.to_string_lossy();
    if s.starts_with(r"\\") || s.starts_with("//") {
        return Err(format!(
            "{}: wintun.dll is not loaded from a network path",
            path.display()
        ));
    }
    Ok(())
}

/// An access-allowed ACE, as far as the check goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowAce {
    /// Only a template for children (`INHERIT_ONLY_ACE`): grants nothing
    /// on this object.
    pub inherit_only: bool,
    pub mask: u32,
    pub sid: String,
}

/// Rights that let a holder change a file, or what a directory holds.
pub const WRITE_RIGHTS: u32 = 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// SIDs that may own or write where `wintun.dll` comes from.
const ADMIN_SIDS: [&str; 3] = [LOCAL_SYSTEM_SID, ADMINISTRATORS_SID, TRUSTED_INSTALLER_SID];

/// SIDs in an ACE that grant nothing to anyone in an access check:
/// `CREATOR OWNER` and `CREATOR GROUP` are templates for inheritance.
const TEMPLATE_SIDS: [&str; 2] = ["S-1-3-0", "S-1-3-1"];

fn is_admin_sid(sid: &str) -> bool {
    ADMIN_SIDS.iter().any(|a| a.eq_ignore_ascii_case(sid))
}

/// Whether an object owned by `owner` with `dacl` (`None`: a null DACL,
/// which grants everyone everything) can be changed only by
/// administrators. Deny ACEs are left out: they can only take away.
pub fn check_admin_only(what: &Path, owner: &str, dacl: Option<&[AllowAce]>) -> Result<(), String> {
    check_rights(what, owner, dacl, WRITE_RIGHTS)
}

/// For a directory above the DLL's: owned by an administrator, and nobody
/// else may rename, replace or take over what it holds
/// ([`RENAME_RIGHTS`]).
pub fn check_ancestor(what: &Path, owner: &str, dacl: Option<&[AllowAce]>) -> Result<(), String> {
    check_rights(what, owner, dacl, RENAME_RIGHTS)
}

/// The owner is an administrator and no one else holds any of `rights`.
fn check_rights(
    what: &Path,
    owner: &str,
    dacl: Option<&[AllowAce]>,
    rights: u32,
) -> Result<(), String> {
    if !is_admin_sid(owner) {
        return Err(format!(
            "{} is owned by {owner}, not LocalSystem, Administrators or TrustedInstaller",
            what.display()
        ));
    }
    let Some(dacl) = dacl else {
        return Err(format!(
            "{} has no DACL: anyone may change it",
            what.display()
        ));
    };
    for ace in dacl {
        if ace.inherit_only || ace.mask & rights == 0 {
            continue;
        }
        let sid = ace.sid.as_str();
        // OWNER RIGHTS is the owner, checked above.
        if is_admin_sid(sid) || sid == "S-1-3-4" || TEMPLATE_SIDS.contains(&sid) {
            continue;
        }
        return Err(format!(
            "{} lets {sid} change it (rights 0x{:x}): wintun.dll must be in an administrators-only place",
            what.display(),
            ace.mask
        ));
    }
    Ok(())
}

/// The Windows side: one handle, its security, its signature, its path.
#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CertGetNameStringW, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Security::{
        GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_NAME_NORMALIZED,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        READ_CONTROL, VOLUME_NAME_DOS,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    use super::{
        ancestors_above, check_admin_only, check_ancestor, check_not_reparse, check_signer,
        final_path_for_load, wintun_path, AllowAce,
    };

    /// Make System32 the only place DLLs this process loads by name are
    /// searched for: not the current directory, the executable's
    /// directory or `PATH`. (On MSVC builds wry links the WebView2 loader
    /// statically, so the app ships no DLL of its own.)
    pub fn harden_dll_search() -> io::Result<()> {
        // SAFETY: plain call with a valid flag.
        if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn denied(e: String) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, e)
    }

    /// Closes the handle on every path out.
    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: a handle this module opened and nobody else closes.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Open `path` without following a final reparse point. A file: read,
    /// shared for reading only, so it cannot be written, renamed or deleted
    /// while open. A directory: its attributes and security only.
    fn open(path: &Path, dir: bool) -> io::Result<Owned> {
        let w = wide(path);
        let (access, share, flags) = if dir {
            (
                READ_CONTROL | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            )
        } else {
            (
                FILE_GENERIC_READ,
                FILE_SHARE_READ,
                FILE_FLAG_OPEN_REPARSE_POINT,
            )
        };
        // SAFETY: NUL-terminated path; no security attributes or template.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                access,
                share,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::other(format!(
                "cannot open {}: {}",
                path.display(),
                io::Error::last_os_error()
            )));
        }
        Ok(Owned(h))
    }

    fn attributes(h: &Owned) -> io::Result<u32> {
        // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `h` is open; `info` is a valid out-pointer.
        if unsafe { GetFileInformationByHandle(h.0, &raw mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.dwFileAttributes)
    }

    /// `S-1-5-...` for `sid`.
    ///
    /// # Safety
    /// `sid` points to a valid SID.
    unsafe fn sid_string(sid: PSID) -> io::Result<String> {
        let mut out: *mut u16 = std::ptr::null_mut();
        // SAFETY: the caller vouches for `sid`; `out` receives a
        // LocalAlloc'd NUL-terminated string, freed below.
        if unsafe { ConvertSidToStringSidW(sid, &raw mut out) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0;
        // SAFETY: `out` is NUL-terminated, so every read up to the NUL is in it.
        while unsafe { *out.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: `out` holds `len` initialized u16s.
        let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, len) });
        // SAFETY: `out` came from LocalAlloc and is not used again.
        unsafe { LocalFree(out.cast()) };
        Ok(s)
    }

    /// The owner and allow ACEs of the object behind `h`; `None` for a
    /// null DACL.
    fn object_security(path: &Path, h: &Owned) -> io::Result<(String, Option<Vec<AllowAce>>)> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `h` is open with READ_CONTROL; the out-pointers point into
        // `sd`, which is freed below after their last use.
        let rc = unsafe {
            GetSecurityInfo(
                h.0,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                std::ptr::null_mut(),
                &raw mut dacl,
                std::ptr::null_mut(),
                &raw mut sd,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(rc).unwrap_or(i32::MAX),
            ));
        }
        let result = (|| {
            // SAFETY: `owner` is a valid SID inside `sd`.
            let owner = unsafe { sid_string(owner) }?;
            if dacl.is_null() {
                return Ok((owner, None));
            }
            // SAFETY: a non-null DACL inside `sd`.
            let count = unsafe { (*dacl).AceCount };
            let mut aces = Vec::new();
            for i in 0..u32::from(count) {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                // SAFETY: `i` is below the ACE count.
                if unsafe { GetAce(dacl, i, &raw mut ace) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: every ACE starts with an ACE_HEADER.
                let header = unsafe { ace.cast::<ACE_HEADER>().read_unaligned() };
                match header.AceType {
                    // ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE:
                    // the same layout, SID after the mask.
                    0 | 9 => {
                        let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
                        // SAFETY: an allow ACE of this layout; the SID starts
                        // at `SidStart` and lies within the ACE.
                        let (mask, sid) = unsafe {
                            (
                                (*allowed).Mask,
                                sid_string((&raw mut (*allowed).SidStart).cast())?,
                            )
                        };
                        aces.push(AllowAce {
                            inherit_only: u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0,
                            mask,
                            sid,
                        });
                    }
                    // Deny ACEs only take rights away.
                    1 | 6 | 10 | 12 => {}
                    other => {
                        return Err(io::Error::other(format!(
                            "{} has an ACE of type {other}, which is not judged",
                            path.display()
                        )))
                    }
                }
            }
            Ok((owner, Some(aces)))
        })();
        // SAFETY: allocated by GetSecurityInfo, freed once; nothing points
        // into it any more.
        unsafe { LocalFree(sd) };
        result
    }

    /// The real path of the object behind `h`.
    fn final_path(h: &Owned) -> io::Result<String> {
        let mut buf = vec![0u16; 1024];
        loop {
            // SAFETY: `h` is open; `buf` holds `buf.len()` u16s.
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    h.0,
                    buf.as_mut_ptr(),
                    u32::try_from(buf.len()).unwrap_or(u32::MAX),
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                )
            } as usize;
            if n == 0 {
                return Err(io::Error::last_os_error());
            }
            if n < buf.len() {
                return Ok(String::from_utf16_lossy(&buf[..n]));
            }
            buf.resize(n + 1, 0);
        }
    }

    /// Check a valid Authenticode signature on the file behind `h`, and
    /// return its signer's subject and issuer names. Revocation is not
    /// checked: the app may start before the network is up, and the file
    /// is in an administrators-only place anyway.
    fn signature(path: &Path, h: &Owned) -> io::Result<(String, String)> {
        let wpath = wide(path);
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
            pcwszFilePath: wpath.as_ptr(),
            hFile: h.0,
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_DATA>()).unwrap_or(0),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };
        data.Anonymous.pFile = &raw mut file;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `data`, `file`, the path and `h` outlive both calls; the
        // state opened here is closed below.
        let rc = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &raw mut action,
                (&raw mut data).cast(),
            )
        };
        let result = if rc == 0 {
            // SAFETY: after a successful verify, the state data holds the
            // provider data and its signer chain until it is closed.
            unsafe { signer_names(data.hWVTStateData) }
        } else {
            Err(denied(format!(
                "{} has no valid signature (WinVerifyTrust: 0x{:08x})",
                path.display(),
                rc.cast_unsigned()
            )))
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: closes the state the first call opened.
        unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &raw mut action,
                (&raw mut data).cast(),
            )
        };
        result
    }

    /// The subject and issuer display names of the first signer's
    /// certificate.
    ///
    /// # Safety
    /// `state` is the open state of a successful `WinVerifyTrust`.
    unsafe fn signer_names(state: HANDLE) -> io::Result<(String, String)> {
        let none = || io::Error::other("no signer in the signature");
        // SAFETY: the caller vouches for `state`.
        let prov = unsafe { WTHelperProvDataFromStateData(state) };
        if prov.is_null() {
            return Err(none());
        }
        // SAFETY: `prov` is the state's provider data.
        let signer = unsafe { WTHelperGetProvSignerFromChain(prov, 0, 0, 0) };
        // SAFETY: a non-null signer from the provider data.
        if signer.is_null() || unsafe { (*signer).csCertChain } == 0 {
            return Err(none());
        }
        // SAFETY: the chain has at least one entry; the first is the signer's.
        let cert = unsafe { (*(*signer).pasCertChain).pCert };
        if cert.is_null() {
            return Err(none());
        }
        let name = |flags: u32| {
            let mut buf = [0u16; 256];
            // SAFETY: `cert` is a live certificate context; `buf` holds 256 u16s.
            let n = unsafe {
                CertGetNameStringW(
                    cert,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    flags,
                    std::ptr::null(),
                    buf.as_mut_ptr(),
                    u32::try_from(buf.len()).unwrap_or(0),
                )
            };
            // `n` counts the NUL.
            let len = usize::try_from(n)
                .unwrap_or(0)
                .saturating_sub(1)
                .min(buf.len());
            String::from_utf16_lossy(&buf[..len])
        };
        Ok((name(0), name(CERT_NAME_ISSUER_FLAG)))
    }

    /// Check one directory above the DLL's, by handle.
    fn check_dir(dir: &Path, strict: bool) -> io::Result<()> {
        let h = open(dir, true)?;
        let attrs = attributes(&h)?;
        check_not_reparse(dir, attrs).map_err(denied)?;
        if attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(denied(format!("{} is not a directory", dir.display())));
        }
        let (owner, dacl) = object_security(dir, &h)?;
        if strict {
            check_admin_only(dir, &owner, dacl.as_deref()).map_err(denied)
        } else {
            check_ancestor(dir, &owner, dacl.as_deref()).map_err(denied)
        }
    }

    /// The checks on an open `wintun.dll` handle, returning the path to
    /// load: no reparse point, administrators-only, signed by WireGuard
    /// LLC (issued by DigiCert's EV CA), its directory administrators-only
    /// and every directory above it safe ([`check_ancestor`]).
    fn check_open_dll(path: &Path, h: &Owned) -> io::Result<PathBuf> {
        let attrs = attributes(h)?;
        check_not_reparse(path, attrs).map_err(denied)?;
        if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(denied(format!("{} is a directory", path.display())));
        }
        let (owner, dacl) = object_security(path, h)?;
        check_admin_only(path, &owner, dacl.as_deref()).map_err(denied)?;
        let (subject, issuer) = signature(path, h)?;
        check_signer(path, &subject, &issuer).map_err(denied)?;
        let real = final_path_for_load(&final_path(h)?).map_err(denied)?;
        let dir = real
            .parent()
            .ok_or_else(|| denied(format!("{} has no directory", real.display())))?;
        check_dir(dir, true)?;
        for above in ancestors_above(dir) {
            check_dir(&above, false)?;
        }
        Ok(real)
    }

    /// Find, check and load `wintun.dll` (see the module docs): opened
    /// once, checked on that handle, and loaded from its real path while
    /// the handle keeps it from changing.
    pub(crate) fn load_wintun(configured: Option<&Path>) -> io::Result<(wintun::Wintun, PathBuf)> {
        let exe = std::env::current_exe()?;
        let path = wintun_path(configured, &exe)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let h = open(&path, false)?;
        let real = check_open_dll(&path, &h)?;
        // SAFETY: loading runs the DLL's initialisation; it is the checked,
        // signed wintun.dll in an administrators-only place, held open (no
        // write or delete sharing) until this returns, and its own imports
        // are resolved from its directory and System32 only.
        let lib = unsafe {
            libloading::os::windows::Library::load_with_flags(
                &real,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .map_err(|e| io::Error::other(format!("cannot load {}: {e}", real.display())))?;
        drop(h);
        // SAFETY: as above; this resolves wintun's exports from `lib`.
        let wintun = unsafe { wintun::load_from_library(libloading::Library::from(lib)) }
            .map_err(|e| io::Error::other(format!("{} is not wintun: {e}", real.display())))?;
        Ok((wintun, real))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn system32() -> PathBuf {
            std::env::var_os("SystemRoot")
                .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
                .join("System32")
        }

        #[test]
        fn system32_and_the_directories_above_it_pass() {
            check_dir(&system32(), true).unwrap();
            for above in ancestors_above(&system32()) {
                check_dir(&above, false).unwrap();
            }
        }

        #[test]
        fn a_user_writable_directory_is_refused() {
            // The temporary directory belongs to the user running the tests.
            let err = check_dir(&std::env::temp_dir(), true).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        }

        #[test]
        fn a_microsoft_binary_is_not_wintun() {
            // kernel32.dll is signed by Microsoft (or only in a catalog):
            // never by WireGuard LLC.
            let path = system32().join("kernel32.dll");
            let h = open(&path, false).unwrap();
            let err = check_open_dll(&path, &h).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        }

        #[test]
        fn the_final_path_of_an_open_file_is_local() {
            let path = system32().join("kernel32.dll");
            let h = open(&path, false).unwrap();
            let real = final_path_for_load(&final_path(&h).unwrap()).unwrap();
            assert!(real.ends_with("kernel32.dll"), "{}", real.display());
        }

        #[test]
        fn a_relative_configured_path_is_refused_before_anything_loads() {
            let err = load_wintun(Some(Path::new("wintun.dll")))
                .err()
                .expect("refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        }

        #[test]
        fn the_search_order_can_be_hardened() {
            harden_dll_search().unwrap();
        }
    }
}

#[cfg(windows)]
pub use win::harden_dll_search;
#[cfg(windows)]
pub(crate) use win::load_wintun;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    const EXE: &str = r"C:\Program Files\yip\yipd.exe";
    #[cfg(not(windows))]
    const EXE: &str = "/opt/yip/yipd.exe";

    #[test]
    fn defaults_to_next_to_the_executable() {
        let p = wintun_path(None, Path::new(EXE)).unwrap();
        assert_eq!(p, Path::new(EXE).parent().unwrap().join("wintun.dll"));
    }

    #[test]
    fn a_configured_path_must_be_absolute_and_local() {
        let elsewhere = Path::new(EXE)
            .parent()
            .unwrap()
            .join("lib")
            .join("wintun.dll");
        assert_eq!(
            wintun_path(Some(&elsewhere), Path::new(EXE)).unwrap(),
            elsewhere
        );
        for bad in ["wintun.dll", r".\wintun.dll", "lib/wintun.dll"] {
            let err = wintun_path(Some(Path::new(bad)), Path::new(EXE)).unwrap_err();
            assert!(err.contains("absolute"), "{bad}: {err}");
        }
        // The executable's own path too.
        assert!(wintun_path(None, Path::new("yipd.exe")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn network_paths_are_refused() {
        for bad in [
            r"\\server\share\wintun.dll",
            r"\\?\UNC\server\share\wintun.dll",
        ] {
            assert!(
                wintun_path(Some(Path::new(bad)), Path::new(EXE)).is_err(),
                "{bad}"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn network_paths_are_refused() {
        assert!(wintun_path(Some(Path::new("//server/share/wintun.dll")), Path::new(EXE)).is_err());
    }

    fn ace(sid: &str, mask: u32) -> AllowAce {
        AllowAce {
            inherit_only: false,
            mask,
            sid: sid.into(),
        }
    }

    const USERS: &str = "S-1-5-32-545";
    const AUTH_USERS: &str = "S-1-5-11";
    const RX: u32 = 0x0012_00a9;

    /// `C:\Program Files` as installed.
    fn program_files() -> Vec<AllowAce> {
        vec![
            ace(TRUSTED_INSTALLER_SID, 0x001f_01ff),
            ace(LOCAL_SYSTEM_SID, 0x0013_01bf),
            ace(ADMINISTRATORS_SID, 0x0013_01bf),
            ace(USERS, RX),
            AllowAce {
                inherit_only: true,
                mask: 0x1000_0000,
                sid: "S-1-3-0".into(),
            },
            ace("S-1-15-2-1", RX),
        ]
    }

    #[test]
    fn program_files_is_admin_only() {
        let p = Path::new("dir");
        assert_eq!(
            check_admin_only(p, TRUSTED_INSTALLER_SID, Some(&program_files())),
            Ok(())
        );
        assert_eq!(
            check_admin_only(p, "s-1-5-18", Some(&program_files())),
            Ok(())
        );
    }

    #[test]
    fn any_write_right_for_others_is_refused() {
        let p = Path::new("dir");
        for bit in [
            0x2,
            0x4,
            0x10,
            0x40,
            0x100,
            0x1_0000,
            0x4_0000,
            0x8_0000,
            0x1000_0000,
            0x4000_0000,
        ] {
            for who in [USERS, AUTH_USERS, "S-1-1-0", "S-1-5-21-1-2-3-1001"] {
                let mut dacl = program_files();
                dacl.push(ace(who, RX | bit));
                let err = check_admin_only(p, ADMINISTRATORS_SID, Some(&dacl)).unwrap_err();
                assert!(err.contains(who), "{who} {bit:#x}: {err}");
            }
        }
    }

    #[test]
    fn templates_and_owner_rights_grant_nothing_here() {
        let p = Path::new("dir");
        let dacl = vec![
            ace("S-1-3-0", 0x1000_0000),
            ace("S-1-3-1", 0x4000_0000),
            ace("S-1-3-4", 0x001f_01ff),
            AllowAce {
                inherit_only: true,
                mask: 0x4000_0000,
                sid: USERS.into(),
            },
        ];
        assert_eq!(check_admin_only(p, ADMINISTRATORS_SID, Some(&dacl)), Ok(()));
    }

    #[test]
    fn the_signer_and_its_issuer_are_pinned() {
        let p = Path::new("wintun.dll");
        assert_eq!(check_signer(p, WINTUN_SIGNER, WINTUN_ISSUER), Ok(()));
        let err = check_signer(p, "Microsoft Windows", WINTUN_ISSUER).unwrap_err();
        assert!(err.contains("signed by"), "{err}");
        let err = check_signer(p, WINTUN_SIGNER, "Some Other CA").unwrap_err();
        assert!(err.contains("issued by"), "{err}");
    }

    #[test]
    fn reparse_points_are_refused() {
        let p = Path::new("dir");
        assert!(check_not_reparse(p, 0x10).is_ok());
        assert!(check_not_reparse(p, 0x10 | FILE_ATTRIBUTE_REPARSE_POINT)
            .unwrap_err()
            .contains("junction"));
    }

    #[test]
    fn the_final_path_must_be_a_local_drive() {
        assert_eq!(
            final_path_for_load(r"\\?\C:\Program Files\yip\wintun.dll").unwrap(),
            PathBuf::from(r"C:\Program Files\yip\wintun.dll")
        );
        for bad in [
            r"\\?\UNC\server\share\wintun.dll",
            r"C:\no\prefix.dll",
            r"\\?\Volume{0}\x.dll",
            r"\\?\",
        ] {
            assert!(final_path_for_load(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_directory_above_is_listed_up_to_the_root() {
        let dir = Path::new("/a/b/c");
        assert_eq!(
            ancestors_above(dir),
            [
                PathBuf::from("/a/b"),
                PathBuf::from("/a"),
                PathBuf::from("/")
            ]
        );
        assert!(ancestors_above(Path::new("/")).is_empty());
    }

    /// `C:\` lets Authenticated Users create folders (append data), which
    /// cannot replace an existing child: fine above the DLL's directory,
    /// not for the directory itself.
    #[test]
    fn creating_entries_is_allowed_above_but_not_renaming() {
        let p = Path::new(r"C:\");
        let root = vec![
            ace(TRUSTED_INSTALLER_SID, 0x001f_01ff),
            ace(LOCAL_SYSTEM_SID, 0x001f_01ff),
            ace(ADMINISTRATORS_SID, 0x001f_01ff),
            ace(AUTH_USERS, 0x0000_0004),
            ace(USERS, RX),
        ];
        assert_eq!(
            check_ancestor(p, TRUSTED_INSTALLER_SID, Some(&root)),
            Ok(())
        );
        assert!(check_admin_only(p, TRUSTED_INSTALLER_SID, Some(&root)).is_err());
        for bit in [0x40, 0x1_0000, 0x4_0000, 0x8_0000, 0x1000_0000] {
            let mut dacl = root.clone();
            dacl.push(ace(USERS, RX | bit));
            assert!(
                check_ancestor(p, TRUSTED_INSTALLER_SID, Some(&dacl)).is_err(),
                "{bit:#x}"
            );
        }
        assert!(check_ancestor(p, "S-1-5-21-1-2-3-1001", Some(&root)).is_err());
    }

    #[test]
    fn a_user_owner_or_null_dacl_is_refused() {
        let p = Path::new("dir");
        let err = check_admin_only(p, "S-1-5-21-1-2-3-1001", Some(&program_files())).unwrap_err();
        assert!(err.contains("owned by"), "{err}");
        let err = check_admin_only(p, LOCAL_SYSTEM_SID, None).unwrap_err();
        assert!(err.contains("no DACL"), "{err}");
        assert_eq!(check_admin_only(p, LOCAL_SYSTEM_SID, Some(&[])), Ok(()));
    }
}
