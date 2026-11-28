//! Machine-wide WebView2 data for the elevated copy. The directory is created with
//! its final ACL. A pre-existing directory must have the same owner and access rules.
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{ffi::OsStrExt, fs::MetadataExt, fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CreateDirectoryW, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
    },
};

const INFO: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
// Administrators own the directory. The WebView2 sandbox can traverse/read it.
const ACL: &str =
    "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;AC)(A;OICI;FRFX;;;S-1-15-2-2)";

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn descriptor_text(sd: &Local) -> io::Result<Vec<u16>> {
    let mut text = null_mut();
    let mut len = 0;
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.0,
            SDDL_REVISION_1,
            INFO,
            &mut text,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _buffer = Local(text.cast());
    Ok(unsafe { std::slice::from_raw_parts(text, len as usize) }.to_vec())
}

fn security_descriptor(file: &File) -> io::Result<Vec<u16>> {
    let mut actual = null_mut();
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            INFO,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut actual,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    descriptor_text(&Local(actual))
}

fn same_access(actual: &[u16], expected: &[u16]) -> bool {
    let actual = String::from_utf16_lossy(actual);
    let expected = String::from_utf16_lossy(expected);
    let entries = |sddl: &str| {
        let (header, aces) = sddl.trim_end_matches('\0').split_once('(')?;
        // Windows can record auto-inheritance bookkeeping even on a protected DACL.
        // Keep the owner, protected flag, ACE types, flags, masks and principals strict.
        match header.strip_prefix("O:BAD:P")? {
            "" | "AI" | "AR" | "ARAI" | "AIAR" => {}
            _ => return None,
        }
        let mut rules: Vec<_> = aces.split('(').map(str::to_owned).collect();
        rules.sort_unstable();
        Some(rules)
    };
    entries(&actual).is_some_and(|rules| Some(rules) == entries(&expected))
}

// i18n-skip-begin: stable diagnostic field names and values.
pub(super) fn probe(path: &Path) -> (String, bool) {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return (format!("metadata={}", format_error(&error)), false),
    };
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return ("type=reparse-point".into(), false);
    }
    if !metadata.is_dir() {
        return ("type=file".into(), false);
    }
    let open = |access| {
        OpenOptions::new()
            .access_mode(access)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    };
    let write = |access| match open(access) {
        Ok(_) => "allowed".into(),
        Err(error) => format_error(&error),
    };
    let acl = match open(READ_CONTROL).and_then(|file| security_descriptor(&file)) {
        Ok(sddl) => {
            let sddl = String::from_utf16_lossy(&sddl);
            let owner = if sddl.starts_with("O:BA") { "administrators" }
                else if sddl.starts_with("O:SY") { "system" }
                else { "other" };
            let aces = sddl.trim_end_matches('\0').split('(').skip(1).filter_map(|entry| {
                let mut fields = entry.strip_suffix(')')?.split(';');
                let kind = fields.next()?;
                let flags = fields.next()?;
                let rights = fields.next()?;
                let principal = match fields.nth(2)? {
                    "BA" => "administrators",
                    "SY" => "system",
                    "AC" | "S-1-15-2-1" => "all-app-packages",
                    "S-1-15-2-2" => "restricted-app-packages",
                    _ => "other",
                };
                Some(format!("{principal}:{kind}:{flags}:{rights}"))
            }).take(16).collect::<Vec<_>>().join(",");
            format!("owner={owner} protected_dacl={} acl=[{aces}]", sddl.contains("D:P"))
        }
        Err(error) => format!("acl={}", format_error(&error)),
    };
    (
        format!(
            "type=directory add_subdirectory={} add_file={} {acl}",
            write(FILE_ADD_SUBDIRECTORY),
            write(FILE_ADD_FILE)
        ),
        true,
    )
}

fn format_error(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("{:?}(win32={code})", error.kind()),
        None => format!("{:?}", error.kind()),
    }
}
// i18n-skip-end

/// Return a non-delete-sharing handle to the verified directory for the WebView lifetime.
pub(super) fn open(path: &Path) -> io::Result<File> {
    open_with_acl(path, ACL)
}

pub(super) fn open_with_acl(path: &Path, acl: &str) -> io::Result<File> {
    open_checked(path, acl, true)
}

pub(super) fn open_checked(path: &Path, acl: &str, create: bool) -> io::Result<File> {
    let wide_acl: Vec<_> = acl.encode_utf16().chain(Some(0)).collect();
    let mut sd = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_acl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let expected = Local(sd);
    let attr = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: expected.0,
        bInheritHandle: 0,
    };
    let wide_path: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    if create && unsafe { CreateDirectoryW(wide_path.as_ptr(), &attr) } == 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "WebView2 root is not a regular directory"));
    }
    if !same_access(&security_descriptor(&file)?, &descriptor_text(&expected)?) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "WebView2 root owner or ACL differs from the protected policy"));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_existing_directory_with_inherited_permissions() {
        let mut random = [0u8; 8];
        getrandom::getrandom(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("rxvpn-acl-{:016x}", u64::from_ne_bytes(random)));
        std::fs::create_dir(&path).unwrap();
        let result = open(&path);
        std::fs::remove_dir(path).unwrap();
        assert!(result.is_err());
    }

    #[test]
    fn only_ignores_acl_order_and_inheritance_bookkeeping() {
        let expected: Vec<_> = ACL.encode_utf16().collect();
        let prefix = "O:BAD:P";
        let reversed = ACL[prefix.len()..].split_inclusive(')').rev().collect::<String>();
        let reordered = format!("{prefix}AI{reversed}\0").encode_utf16().collect::<Vec<_>>();
        assert!(same_access(&reordered, &expected));
        for unsafe_acl in [
            ACL.replacen("O:BA", "O:BU", 1),
            ACL.replacen("D:P", "D:AI", 1),
            ACL.replacen("FRFX", "FA", 1),
            format!("{ACL}(A;OICI;FW;;;BU)"),
        ] {
            assert!(!same_access(&unsafe_acl.encode_utf16().collect::<Vec<_>>(), &expected));
        }
    }
}
