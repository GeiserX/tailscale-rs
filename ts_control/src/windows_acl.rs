//! Access lists for the private files and folders of a node on Windows, where a file otherwise
//! takes its rights from the folder that it is made in.
//!
//! The list is the one of Go's `paths.ensureStateDirPermsWindows` (v1.106.8,
//! `paths/paths_windows.go:33-100`): full control for the current user and for Administrators, and
//! nothing from the parent. Go sets it only on a folder that is named `tailscale`.
//!
//! All calls into Win32 are in this module. Existing files are judged and changed through one
//! handle, which does not follow a link, so that nobody can swap the file in between.

use std::{
    collections::HashSet,
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt as _,
        fs::OpenOptionsExt as _,
        io::{AsRawHandle, FromRawHandle as _},
    },
    path::{Path, PathBuf},
    ptr,
    sync::Mutex,
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_EXECUTE, GENERIC_READ,
        GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree, WIN32_ERROR,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACL,
        Authorization::{
            EXPLICIT_ACCESS_W, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS,
            SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
            TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_TYPE, TRUSTEE_W,
        },
        CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GROUP_SECURITY_INFORMATION,
        GetAce, GetSecurityDescriptorControl, GetTokenInformation, InitializeSecurityDescriptor,
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
        SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetKernelObjectSecurity, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_INFORMATION_CLASS,
        TOKEN_PRIMARY_GROUP, TOKEN_QUERY, TOKEN_USER, TokenPrimaryGroup, TokenUser,
        WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinCreatorOwnerSid,
        WinLocalSystemSid,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

/// The rights that let an account look at a file or run it, and nothing else.
const READ_RIGHTS: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;

/// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_DENIED_ACE_TYPE` of `winnt.h`.
const ALLOWED: u8 = 0;
const DENIED: u8 = 1;

/// What accounts other than the current user, SYSTEM and Administrators can do with a file or folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Others {
    /// They have no entry that allows anything.
    Nothing,
    /// They can read.
    Read,
    /// They can write, delete or change the rights, or one of them is the owner. An owner can always
    /// change the rights.
    Write,
}

/// Who can reach a file or folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    /// What other accounts can do.
    pub others: Others,
    /// Whether the owner is not the current user, SYSTEM or Administrators.
    pub foreign_owner: bool,
    /// Whether the entries of the parent folder do not count here.
    pub protected: bool,
}

/// Set the owner of `dir` to the current user, its primary group to the current primary group, and
/// its access list to the private one, also for everything inside that takes its rights from it (Go
/// `ensureStateDirPermsWindows`, `paths/paths_windows.go:46-97`).
pub fn restrict_dir_as_go(dir: &Path) -> io::Result<()> {
    let list = PrivateList::new()?;
    let wide = wide(dir)?;
    // Go's flags: owner, group and DACL, protected so the parent's entries are not inherited.
    let flags = OWNER_SECURITY_INFORMATION
        | GROUP_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: `wide` is NUL-terminated; the SIDs and the ACL live in `list` for the whole call.
    check(unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            flags,
            list.sids.user(),
            list.sids.group(),
            list.dacl.0,
            ptr::null(),
        )
    })
}

/// Create the folder `dir`, and each missing parent, with the private list from the start. A folder
/// that exists is left as it is.
pub fn create_dir_all(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        create_dir_all(parent)?;
    }
    let list = PrivateList::new()?;
    let wide = wide(dir)?;
    let created = list.with_attributes(|attributes| {
        // SAFETY: `wide` is NUL-terminated and `attributes` is valid for the whole call.
        match unsafe { CreateDirectoryW(wide.as_ptr(), attributes) } {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    })?;
    match created {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        created => created,
    }
}

/// Create the file `path` for reading and writing, with the private list before anyone can open it.
/// It fails if something is there already.
pub fn create_new_file(path: &Path) -> io::Result<File> {
    let list = PrivateList::new()?;
    let wide = wide(path)?;
    list.with_attributes(|attributes| {
        // SAFETY: `wide` is NUL-terminated and `attributes` is valid for the whole call.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW returned this open handle, and nothing else owns it.
        Ok(unsafe { File::from_raw_handle(handle) })
    })?
}

/// Open the file or folder at `path` for [`access`] and, as far as the current user may, for
/// [`restrict`]. If it is a link, this opens the link itself.
pub fn open(path: &Path) -> io::Result<File> {
    open_shared(path, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
}

/// [`open`], but nobody can delete, rename or replace it while the handle is open.
pub fn open_held(path: &Path) -> io::Result<File> {
    open_shared(path, FILE_SHARE_READ | FILE_SHARE_WRITE)
}

fn open_shared(path: &Path, share: u32) -> io::Result<File> {
    let look = READ_CONTROL | FILE_READ_ATTRIBUTES;
    let mut last = None;
    // Sharing counts only for handles that can read data, so that `open_held` holds.
    for rights in [WRITE_DAC | WRITE_OWNER, WRITE_DAC, 0] {
        let opened = OpenOptions::new()
            .access_mode(look | FILE_LIST_DIRECTORY | rights)
            .share_mode(share)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path);
        match opened {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => last = Some(e),
            opened => return opened,
        }
    }
    Err(last.unwrap_or_else(|| io::ErrorKind::PermissionDenied.into()))
}

/// Who can reach the open `file`.
pub fn access(file: &impl AsRawHandle) -> io::Result<Access> {
    let sids = Sids::current()?;
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: the handle is open while `file` is borrowed and every out pointer is valid. `owner` and
    // `dacl` point into the descriptor, which `_freed` frees at the end.
    check(unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    })?;
    let _freed = LocalMemory(descriptor.cast());

    let mut control = 0;
    let mut revision = 0;
    // SAFETY: `descriptor` is valid until `_freed` drops, and both out pointers are valid.
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `owner` is null or a valid SID inside `descriptor`.
    let foreign_owner = owner.is_null() || !unsafe { sids.trusted(owner) };
    let mut others = match foreign_owner {
        true => Others::Write,
        false => Others::Nothing,
    };
    if dacl.is_null() {
        // Without a list, everybody can do everything.
        others = Others::Write;
    } else {
        // SAFETY: `dacl` is a valid ACL inside `descriptor`.
        for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
            let mut entry = ptr::null_mut();
            // SAFETY: `index` is below the number of entries.
            if unsafe { GetAce(dacl, index, &mut entry) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
            // SAFETY: every entry starts with an ACE_HEADER.
            let kind = unsafe { (*entry).Header.AceType };
            others = others.max(match kind {
                DENIED => Others::Nothing,
                // SAFETY: an entry of this type is an ACCESS_ALLOWED_ACE, and its SID starts at
                // `SidStart`.
                ALLOWED => unsafe {
                    let sid: PSID = ptr::addr_of_mut!((*entry).SidStart).cast();
                    match (*entry).Mask {
                        0 => Others::Nothing,
                        _ if sids.trusted(sid) || Sids::stands_for_owner(sid) => Others::Nothing,
                        mask if mask & !READ_RIGHTS == 0 => Others::Read,
                        _ => Others::Write,
                    }
                },
                // Entries with a condition or for an object type. Nothing here writes them.
                _ => Others::Write,
            });
        }
    }
    Ok(Access {
        others,
        foreign_owner,
        protected: control & SE_DACL_PROTECTED != 0,
    })
}

/// Give the open `file` the private list. If an account other than the current user, SYSTEM or
/// Administrators owns it, the current user becomes the owner. What is inside a folder keeps its rights.
///
/// A file system without access lists can accept this and do nothing, so this looks again and fails if
/// others still have access.
pub fn restrict(file: &impl AsRawHandle) -> io::Result<()> {
    let list = PrivateList::new()?;
    let mut flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    if access(file)?.foreign_owner {
        flags |= OWNER_SECURITY_INFORMATION;
    }
    list.with_attributes(|attributes| {
        // SAFETY: the handle is open while `file` is borrowed, and the descriptor is valid for the call.
        match unsafe {
            SetKernelObjectSecurity(file.as_raw_handle(), flags, attributes.lpSecurityDescriptor)
        } {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    })??;
    ensure_private(file)
}

/// Fail if an account other than the current user, SYSTEM and Administrators can reach the open `file`.
pub fn ensure_private(file: &impl AsRawHandle) -> io::Result<()> {
    match access(file)?.others {
        Others::Nothing => Ok(()),
        Others::Read => Err(denied("readable by other users")),
        Others::Write => Err(denied("writable by other users")),
    }
}

/// Whether `open_file` is a link or a junction.
pub fn is_link(open_file: &File) -> io::Result<bool> {
    Ok(open_file.metadata()?.file_type().is_symlink())
}

/// Whether this is the first call for `path` and `what` in this process, so that a warning comes once.
pub fn first_time(path: &Path, what: &'static str) -> bool {
    static SEEN: Mutex<Option<HashSet<(PathBuf, &'static str)>>> = Mutex::new(None);
    SEEN.lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_default()
        .insert((path.to_owned(), what))
}

fn denied(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// `path` with a NUL at the end. A long one gets the prefix that lifts the limit of 260 characters, as
/// in `std::fs`.
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let path = std::path::absolute(path)?;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} contains a NUL", path.display()),
        ));
    }
    let start = |prefix: &str| wide.starts_with(&prefix.encode_utf16().collect::<Vec<_>>());
    // CreateDirectoryW has the lower limit, 248 characters.
    if wide.len() >= 247 && !start(r"\\?\") && !start(r"\\.\") {
        let (prefix, skip) = match start(r"\\") {
            true => (r"\\?\UNC\", 2),
            false => (r"\\?\", 0),
        };
        wide = prefix.encode_utf16().chain(wide.split_off(skip)).collect();
    }
    wide.push(0);
    Ok(wide)
}

fn check(rc: WIN32_ERROR) -> io::Result<()> {
    match rc {
        ERROR_SUCCESS => Ok(()),
        rc => Err(io::Error::from_raw_os_error(rc as i32)),
    }
}

/// The accounts of the private list.
struct Sids {
    user: Vec<u64>,
    group: Vec<u64>,
    admins: [u32; SECURITY_MAX_SID_SIZE as usize / 4],
}

impl Sids {
    /// Go `winutil.GetCurrentUserSIDs` and `windows.CreateWellKnownSid(WinBuiltinAdministratorsSid)`.
    fn current() -> io::Result<Self> {
        let token = ProcessToken::open()?;
        let mut sids = Self {
            user: token.information(TokenUser)?,
            group: token.information(TokenPrimaryGroup)?,
            admins: [0; SECURITY_MAX_SID_SIZE as usize / 4],
        };
        let mut len = SECURITY_MAX_SID_SIZE;
        // SAFETY: `admins` has SECURITY_MAX_SID_SIZE writable bytes, 4-byte aligned as a SID needs,
        // and `len` says so. A builtin SID needs no domain SID.
        let made = unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                ptr::null_mut(),
                sids.admins.as_mut_ptr().cast(),
                &mut len,
            )
        };
        match made {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(sids),
        }
    }

    fn user(&self) -> PSID {
        // SAFETY: GetTokenInformation(TokenUser) filled this 8-byte aligned buffer with a TOKEN_USER
        // whose SID points into the same heap buffer, which lives as long as `self`.
        unsafe { (*self.user.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    fn group(&self) -> PSID {
        // SAFETY: as in `user`, for TokenPrimaryGroup and TOKEN_PRIMARY_GROUP.
        unsafe { (*self.group.as_ptr().cast::<TOKEN_PRIMARY_GROUP>()).PrimaryGroup }
    }

    fn admins(&self) -> PSID {
        self.admins.as_ptr().cast_mut().cast()
    }

    /// Whether `sid` is the current user, SYSTEM or Administrators.
    ///
    /// # Safety
    /// `sid` must point to a valid SID.
    unsafe fn trusted(&self, sid: PSID) -> bool {
        // SAFETY: the caller has a valid SID, and `user` returns one.
        unsafe {
            EqualSid(sid, self.user()) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        }
    }

    /// Whether `sid` stands for the owner or for whoever makes a file. The owner is judged apart from
    /// this, and others need another entry before they can make one.
    ///
    /// # Safety
    /// `sid` must point to a valid SID.
    unsafe fn stands_for_owner(sid: PSID) -> bool {
        // SAFETY: the caller has a valid SID.
        unsafe {
            IsWellKnownSid(sid, WinCreatorOwnerSid) != 0
                || IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != 0
        }
    }
}

/// The private list, with the accounts that it names.
struct PrivateList {
    dacl: LocalAcl,
    sids: Sids,
}

impl PrivateList {
    fn new() -> io::Result<Self> {
        let sids = Sids::current()?;
        // Go's two EXPLICIT_ACCESS entries: SET_ACCESS and SUB_CONTAINERS_AND_OBJECTS_INHERIT, one for
        // the user and one for Administrators. Go writes GENERIC_ALL, which is FILE_ALL_ACCESS here.
        let entries = [
            full_control(sids.user(), TRUSTEE_IS_USER),
            full_control(sids.admins(), TRUSTEE_IS_WELL_KNOWN_GROUP),
        ];
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `entries` is a live array of two initialised entries whose SIDs outlive the call.
        // `dacl` receives an ACL that `LocalAcl` frees.
        check(unsafe { SetEntriesInAclW(2, entries.as_ptr(), ptr::null(), &mut dacl) })?;
        Ok(Self {
            dacl: LocalAcl(dacl),
            sids,
        })
    }

    /// Run `call` with a descriptor that has this list and the current user as the owner.
    fn with_attributes<T>(&self, call: impl FnOnce(&SECURITY_ATTRIBUTES) -> T) -> io::Result<T> {
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let sd = ptr::addr_of_mut!(descriptor).cast();
        // SAFETY: `sd` points to a SECURITY_DESCRIPTOR of this frame. It keeps pointers to the SID and
        // the ACL, which live in `self`, and nothing uses it after this function. Revision 1 is the
        // only one.
        let made = unsafe {
            InitializeSecurityDescriptor(sd, 1) != 0
                && SetSecurityDescriptorOwner(sd, self.sids.user(), 0) != 0
                && SetSecurityDescriptorDacl(sd, 1, self.dacl.0, 0) != 0
                && SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
        };
        if !made {
            return Err(io::Error::last_os_error());
        }
        Ok(call(&SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        }))
    }
}

fn full_control(sid: PSID, kind: TRUSTEE_TYPE) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS,
        grfAccessMode: SET_ACCESS,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: kind,
            ptstrName: sid.cast(),
        },
    }
}

/// An ACL from `SetEntriesInAclW`.
struct LocalAcl(*mut ACL);

impl Drop for LocalAcl {
    fn drop(&mut self) {
        // SAFETY: the pointer came from SetEntriesInAclW and is freed exactly once.
        unsafe { LocalFree(self.0.cast()) };
    }
}

/// Memory that a Win32 call allocated for its caller.
struct LocalMemory(*mut core::ffi::c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: the pointer came from GetSecurityInfo and is freed exactly once.
        unsafe { LocalFree(self.0) };
    }
}

/// The current process token, opened for query and closed on drop.
struct ProcessToken(HANDLE);

impl ProcessToken {
    fn open() -> io::Result<Self> {
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle; `handle` is a valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    /// One token information class, in a buffer of 8-byte words so the structure it holds,
    /// which carries pointers into the same buffer, is aligned.
    fn information(&self, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
        let mut len = 0u32;
        // SAFETY: a null buffer of length zero only asks for the size.
        if unsafe { GetTokenInformation(self.0, class, ptr::null_mut(), 0, &mut len) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                return Err(err);
            }
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` holds at least `len` writable bytes.
        if unsafe { GetTokenInformation(self.0, class, buf.as_mut_ptr().cast(), len, &mut len) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }
}

impl Drop for ProcessToken {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcessToken and is closed exactly once.
        unsafe { CloseHandle(self.0) };
    }
}
