//! Droits d'accès d'un fichier réservés au compte courant, par l'API de sécurité de
//! Windows (lancer `icacls` faisait réagir les antivirus).

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, GENERIC_ALL, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Équivalent de `icacls <fichier> /inheritance:r /grant:r <compte>:(F)` : héritage coupé,
/// une seule entrée, contrôle total pour le compte qui exécute le programme. Renvoie le
/// code d'erreur Windows en cas d'échec.
pub fn restrict_to_current_user(path: &Path) -> Result<(), u32> {
    // SAFETY : jeton fermé avant de sortir ; tampon TOKEN_USER de la taille demandée par
    // Windows (aligné sur 8 octets) ; liste ACL libérée par LocalFree.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(windows_sys::Win32::Foundation::GetLastError());
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return Err(windows_sys::Win32::Foundation::GetLastError());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: user.User.Sid as *mut u16,
            },
        };
        let mut acl: *mut ACL = null_mut();
        let e = SetEntriesInAclW(1, &entry, null_mut(), &mut acl);
        if e != 0 {
            return Err(e);
        }
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let e = SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null_mut(),
        );
        LocalFree(acl as _);
        if e != 0 {
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// Fichier temporaire restreint : toujours lisible et modifiable par nous.
    #[test]
    fn restricted_file_stays_usable() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("coffre.bin");
        std::fs::write(&f, b"a").unwrap();
        super::restrict_to_current_user(&f).unwrap();
        std::fs::write(&f, b"b").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"b");
    }
}
