//go:build windows

package lock

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fileReadData = 0x0001
	fileExecute  = 0x0020
)

var (
	modAdvapi32           = windows.NewLazySystemDLL("advapi32.dll")
	procGetAclInformation = modAdvapi32.NewProc("GetAclInformation")
	procGetAce            = modAdvapi32.NewProc("GetAce")
)

type aclSizeInformation struct {
	AceCount      uint32
	AclBytesInUse uint32
	AclBytesFree  uint32
}

type aceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

type accessDeniedAce struct {
	Header   aceHeader
	Mask     uint32
	SidStart uint32
}

func currentUserSID() (*windows.SID, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return nil, ErrPermissionDenied
	}
	return user.User.Sid, nil
}

func lockMaskForPath(path string) uint32 {
	ext := strings.ToLower(filepath.Ext(path))
	// Script wrappers (.cmd/.ps1/extensionless npm shims) are read by cmd/powershell instead of CreateProcess.
	if ext == ".cmd" || ext == ".bat" || ext == ".ps1" || ext == "" {
		return fileExecute | fileReadData
	}
	return fileExecute
}

// isFileLockedPlatform inspects the file's NTFS DACL for an explicit ACCESS_DENIED_ACE
// blocking FILE_EXECUTE (or FILE_READ_DATA|FILE_EXECUTE for script shims) for the current user SID.
func isFileLockedPlatform(path string) bool {
	sid, err := currentUserSID()
	if err != nil {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))

	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false
	}

	var sizeInfo aclSizeInformation
	const aclSizeInfoClass = 2
	r1, _, _ := procGetAclInformation.Call(
		uintptr(unsafe.Pointer(dacl)),
		uintptr(unsafe.Pointer(&sizeInfo)),
		unsafe.Sizeof(sizeInfo),
		aclSizeInfoClass,
	)
	if r1 == 0 {
		return false
	}

	reqMask := lockMaskForPath(path)
	const accessDeniedAceType = 1
	for i := uint32(0); i < sizeInfo.AceCount; i++ {
		var acePtr unsafe.Pointer
		r, _, _ := procGetAce.Call(uintptr(unsafe.Pointer(dacl)), uintptr(i), uintptr(unsafe.Pointer(&acePtr)))
		if r == 0 || acePtr == nil {
			continue
		}
		hdr := (*aceHeader)(acePtr)
		if hdr.AceType != accessDeniedAceType {
			continue
		}
		denied := (*accessDeniedAce)(acePtr)
		aceSID := (*windows.SID)(unsafe.Pointer(&denied.SidStart))
		if windows.EqualSid(aceSID, sid) && (denied.Mask&reqMask) == reqMask {
			return true
		}
	}
	return false
}

// setFileLockedPlatform adds or removes an explicit current-user DENY ACE on NTFS without needing Admin rights
// for user-owned binaries under %LOCALAPPDATA% / %USERPROFILE% / %APPDATA%.
func setFileLockedPlatform(path string, locked bool) error {
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return ErrNotFound
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return ErrPermissionDenied
		}
		return fmt.Errorf("读取文件权限失败 (%s): %w", path, err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))

	oldDACL, _, err := sd.DACL()
	if err != nil {
		return err
	}

	mask := lockMaskForPath(path)
	var ea []windows.EXPLICIT_ACCESS
	if locked {
		ea = []windows.EXPLICIT_ACCESS{
			{
				AccessPermissions: windows.ACCESS_MASK(mask),
				AccessMode:        windows.DENY_ACCESS,
				Inheritance:       windows.NO_INHERITANCE,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_USER,
					TrusteeValue: windows.TrusteeValueFromSID(sid),
				},
			},
		}
	} else {
		// Revoke any existing DENY ACEs for this user SID and restore full execute/read rights.
		ea = []windows.EXPLICIT_ACCESS{
			{
				AccessPermissions: windows.ACCESS_MASK(mask),
				AccessMode:        windows.REVOKE_ACCESS,
				Inheritance:       windows.NO_INHERITANCE,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_USER,
					TrusteeValue: windows.TrusteeValueFromSID(sid),
				},
			},
			{
				AccessPermissions: windows.GENERIC_ALL,
				AccessMode:        windows.GRANT_ACCESS,
				Inheritance:       windows.NO_INHERITANCE,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_USER,
					TrusteeValue: windows.TrusteeValueFromSID(sid),
				},
			},
		}
	}

	newDACL, err := windows.ACLFromEntries(ea, oldDACL)
	if err != nil {
		return fmt.Errorf("构造 NTFS ACL 失败: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(newDACL)))

	err = windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
		nil,
		nil,
		newDACL,
		nil,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return ErrPermissionDenied
		}
		return fmt.Errorf("应用 NTFS ACL 失败 (%s): %w", path, err)
	}
	return nil
}
