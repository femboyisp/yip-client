//! Opening `yipd`'s named pipe with exactly the access its DACL grants.
//!
//! yipd's pipe (femboyisp/yip#548) grants its control clients `0x12019b`:
//! read and write data, attributes and extended attributes, `READ_CONTROL`
//! and `SYNCHRONIZE`, but not `FILE_CREATE_PIPE_INSTANCE`, so a client
//! cannot add instances of yipd's pipe. The app asks for exactly that mask
//! rather than tokio's `GENERIC_READ | GENERIC_WRITE`, which Windows also
//! lets through (CI showed it), so the access it holds is what yipd grants
//! and no more.
#![allow(unsafe_code)]

use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::RawHandle;
use std::path::Path;

use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};

/// `FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_EA |
/// FILE_WRITE_ATTRIBUTES`: what yipd's pipe DACL grants. It keeps
/// `READ_CONTROL`, which the owner check (`GetSecurityInfo`) needs.
pub const PIPE_CLIENT_ACCESS: u32 = 0x0012_019b;

/// Open the pipe at `path` for overlapped I/O with [`PIPE_CLIENT_ACCESS`],
/// identifying (not impersonable by) the server. Needs a tokio runtime.
pub(crate) fn open_pipe(path: &Path) -> std::io::Result<NamedPipeClient> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call;
    // the security attributes and template handle may be null.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            PIPE_CLIENT_ACCESS,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `h` is an open pipe handle that nothing else owns; tokio takes
    // ownership (and closes it on error).
    unsafe { NamedPipeClient::from_raw_handle(h as RawHandle) }
}
