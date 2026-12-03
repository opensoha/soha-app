Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "wails_tools.nsh"

!ifndef ARG_SOHA_PAYLOAD
    !error "Prepare and verify the Soha payload with package_nsis.py"
!endif
!ifndef ARG_SOHA_BINARY_DIR
    !error "Missing Soha output directory"
!endif
!if "${WAILS_INSTALL_SCOPE}" != "machine"
    !error "Soha endpoint networking requires machine installation"
!endif

!define MUI_ICON "..\icon.ico"
!define MUI_UNICON "..\icon.ico"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"

LangString SetupFailed ${LANG_ENGLISH} "Soha could not complete setup. Review the installation log and run setup again."
LangString SetupFailed ${LANG_SIMPCHINESE} "Soha 安装未完成。请查看安装日志后重新运行安装程序。"
LangString RemovalFailed ${LANG_ENGLISH} "Soha could not complete removal. Review the installation log and run the uninstaller again."
LangString RemovalFailed ${LANG_SIMPCHINESE} "Soha 卸载未完成。请查看日志后重新运行卸载程序。"
LangString InvalidServer ${LANG_ENGLISH} "/SERVER requires a valid HTTP or HTTPS server origin."
LangString InvalidServer ${LANG_SIMPCHINESE} "/SERVER 需要有效的 HTTP 或 HTTPS 服务器地址。"

Name "${INFO_PRODUCTNAME}"
OutFile "${ARG_SOHA_BINARY_DIR}\${INFO_PROJECTNAME}-${ARCH}-installer.exe"
InstallDir "$PROGRAMFILES64\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}"
ShowInstDetails show
ShowUninstDetails show

Var Stage
Var Server
Var Active
Var SetupStep

!macro ReportSetupFailure Detail
    Push $1
    Push $2
    Push $3
    Push $4
    StrCpy $2 "${Detail}$\r$\n"
    System::Call 'kernel32::GetStdHandle(i -12) p .r1'
    System::Call 'kernel32::lstrlenW(w r2) i .r3'
    IntOp $3 $3 * 2
    System::Call 'kernel32::WriteFile(p r1, w r2, i r3, *i .r4, p 0) i'
    Pop $4
    Pop $3
    Pop $2
    Pop $1
!macroend

!macro LockSetup FailureMessage
    ; Keep the NSIS shell integration and the SCM switch in one writer.
    System::Call 'kernel32::CreateMutexW(p 0, i 1, w "Global\OpenSoha.Soha.Setup") p .r0 ?e'
    Pop $1
    ${If} $0 P= 0
    ${OrIf} $1 = 183
        !insertmacro ReportSetupFailure "The setup mutex could not be acquired (Win32 status $1)."
        SetErrorLevel 1
        Abort "${FailureMessage}"
    ${EndIf}
    ; The process retains the mutex handle until NSIS finishes or exits.
!macroend

Function .onInit
    !insertmacro wails.checkArchitecture
    ; The SCM helper and the installer share the same protected machine root.
    StrCpy $INSTDIR "$PROGRAMFILES64\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}"
    System::Call 'kernel32::GetUserDefaultUILanguage() i .r0'
    ${If} $0 = 2052
    ${OrIf} $0 = 4100
        StrCpy $LANGUAGE ${LANG_SIMPCHINESE}
    ${EndIf}
    ${GetParameters} $0
    ClearErrors
    ; GetOptions uses the first option character as the delimiter.
    ${GetOptions} " $0" " /SERVER=" $Server
    IfErrors no_server_option
    StrCmp $Server "" 0 no_server_option
    SetErrorLevel 2
    Abort "$(InvalidServer)"
no_server_option:
FunctionEnd

Function CreatePrivateStage
    StrCpy $SetupStep "reserve a staging path"
    ClearErrors
    GetTempFileName $Stage "$PROGRAMFILES64"
    IfErrors stage_failed
    Delete "$Stage"
    ; NSIS is a 32-bit process. Supply a non-inheritable SECURITY_ATTRIBUTES
    ; containing a protected administrative DACL at creation time.
    StrCpy $SetupStep "prepare the staging security descriptor"
    System::Call 'advapi32::ConvertStringSecurityDescriptorToSecurityDescriptorW(w "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", i 1, *p .r2, p 0) i .r0'
    StrCmp $0 0 stage_failed
    StrCpy $SetupStep "create the protected staging directory"
    System::Call '*(i 12, p r2, i 0) p .r3'
    System::Call 'kernel32::CreateDirectoryW(w "$Stage", p r3) i .r0'
    System::Free $3
    System::Call 'kernel32::LocalFree(p r2) p'
    StrCmp $0 0 stage_failed
    ; NSIS creates payload files with the token's default owner. Select the
    ; built-in Administrators SID before extracting executable files.
    StrCpy $SetupStep "open the installer access token"
    System::Call 'advapi32::OpenProcessToken(p -1, i 0x0080, *p .r4) i .r0'
    StrCmp $0 0 stage_failed
    StrCpy $SetupStep "resolve the Administrators SID"
    System::Call 'advapi32::ConvertStringSidToSidW(w "S-1-5-32-544", *p .r2) i .r0'
    StrCmp $0 0 close_token
    StrCpy $SetupStep "set the installer token owner"
    System::Call '*(p r2) p .r3'
    System::Call 'advapi32::SetTokenInformation(p r4, i 4, p r3, i 4) i .r0'
    System::Free $3
    System::Call 'kernel32::LocalFree(p r2) p'
close_token:
    System::Call 'kernel32::CloseHandle(p r4) i'
    StrCmp $0 0 stage_failed
    Return
stage_failed:
    !insertmacro ReportSetupFailure "The installer could not $SetupStep."
    SetErrorLevel 1
    Abort "$(SetupFailed)"
FunctionEnd

Function RemovePrivateStage
    SetOutPath "$PROGRAMFILES64"
    Delete "$Stage\${PRODUCT_EXECUTABLE}"
    Delete "$Stage\soha-app-service.exe"
    Delete "$Stage\soha-app-installer.exe"
    Delete "$Stage\wintun.dll"
    Delete "$Stage\network-components.json"
    Delete "$Stage\payload.json"
    Delete "$Stage\mihomo\mihomo.exe"
    Delete "$Stage\third-party\NOTICE.txt"
    Delete "$Stage\third-party\Wintun-LICENSE.txt"
    Delete "$Stage\third-party\mihomo-LICENSE.txt"
    Delete "$Stage\third-party\mihomo-source.tar.gz"
    RMDir "$Stage\mihomo"
    RMDir "$Stage\third-party"
    RMDir "$Stage"
FunctionEnd

Section
    !insertmacro LockSetup "$(SetupFailed)"
    !insertmacro wails.setShellContext
    !insertmacro wails.webview2runtime

    Call CreatePrivateStage
    SetOutPath "$Stage"
    !insertmacro wails.files
    File "${ARG_SOHA_PAYLOAD}\soha-app-service.exe"
    File "${ARG_SOHA_PAYLOAD}\soha-app-installer.exe"
    File "${ARG_SOHA_PAYLOAD}\wintun.dll"
    File "${ARG_SOHA_PAYLOAD}\network-components.json"
    File "${ARG_SOHA_PAYLOAD}\payload.json"
    SetOutPath "$Stage\mihomo"
    File "${ARG_SOHA_PAYLOAD}\mihomo\mihomo.exe"
    SetOutPath "$Stage\third-party"
    File "${ARG_SOHA_PAYLOAD}\third-party\NOTICE.txt"
    File "${ARG_SOHA_PAYLOAD}\third-party\Wintun-LICENSE.txt"
    File "${ARG_SOHA_PAYLOAD}\third-party\mihomo-LICENSE.txt"
    File "${ARG_SOHA_PAYLOAD}\third-party\mihomo-source.tar.gz"
    SetOutPath "$Stage"

    StrCpy $1 ""
    StrCmp $Server "" start_helper
    StrCpy $1 '$\"$Server$\"'
start_helper:
    nsExec::ExecToStack /OEM '"$Stage\soha-app-installer.exe" install $1'
    Pop $0
    Pop $Active
    Call RemovePrivateStage
    StrCmp $0 "0" service_ready
    DetailPrint "$Active"
    !insertmacro ReportSetupFailure "Installation helper returned $0. $Active"
    SetErrorLevel 1
    Abort "$(SetupFailed)"
service_ready:
    StrCpy $Active "$INSTDIR\versions\$Active"
    SetOutPath "$Active"
    CreateShortcut "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk" "$Active\${PRODUCT_EXECUTABLE}"
    CreateShortcut "$DESKTOP\${INFO_PRODUCTNAME}.lnk" "$Active\${PRODUCT_EXECUTABLE}"
    !insertmacro wails.associateFiles
    !insertmacro wails.associateCustomProtocols

    !insertmacro wails.writeUninstaller
    SetRegView 64
    WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$Active\${PRODUCT_EXECUTABLE}"
    WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$Active"
SectionEnd

Section "uninstall"
    !insertmacro LockSetup "$(RemovalFailed)"
    !insertmacro wails.setShellContext
    StrCpy $INSTDIR "$PROGRAMFILES64\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}"
    nsExec::ExecToStack /OEM '"$INSTDIR\soha-app-installer.exe" uninstall'
    Pop $0
    Pop $1
    StrCmp $0 "0" service_removed
    DetailPrint "$1"
    !insertmacro ReportSetupFailure "Removal helper returned $0. $1"
    SetErrorLevel 1
    Abort "$(RemovalFailed)"
service_removed:
    SetOutPath "$PROGRAMFILES64"
    Delete "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk"
    Delete "$DESKTOP\${INFO_PRODUCTNAME}.lnk"

    !insertmacro wails.unassociateFiles
    !insertmacro wails.unassociateCustomProtocols

    !insertmacro wails.deleteUninstaller
    Delete "$INSTDIR\soha-app-installer.exe"
    Delete "$INSTDIR\.install-state\transaction.lock"
    Delete "$INSTDIR\.install-state\recovery-service.exe"
    RMDir "$INSTDIR\.install-state"
    RMDir "$INSTDIR"
SectionEnd
