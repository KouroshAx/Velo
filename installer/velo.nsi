; Velo v0.0.10-alpha — Single-File NSIS Windows Installer Script
; Build with: makensis installer\velo.nsi

!include "MUI2.nsh"

Name "Velo 0.0.10-alpha"
OutFile "..\release\Velo-0.0.10-alpha-Setup-x64.exe"
InstallDir "$LOCALAPPDATA\Programs\Velo"
InstallDirRegKey HKCU "Software\Velo" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ICON "..\assets\icon.ico"
!define MUI_UNICON "..\assets\icon.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\velo.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Velo"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Velo Core" SecCore
  SetOutPath "$INSTDIR"
  File "..\release\Velo-0.0.10-alpha\velo.exe"
  File "..\release\Velo-0.0.10-alpha\xray.exe"
  File "..\release\Velo-0.0.10-alpha\WinDivert.dll"
  File "..\release\Velo-0.0.10-alpha\WinDivert64.sys"
  File "..\release\Velo-0.0.10-alpha\zeltun.dll"
  File "..\release\Velo-0.0.10-alpha\wintun.dll"

  WriteRegStr HKCU "Software\Velo" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Velo" "DisplayName" "Velo"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Velo" "DisplayVersion" "0.0.10-alpha"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Velo" "Publisher" "Velo"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Velo" "DisplayIcon" "$INSTDIR\velo.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Velo" "UninstallString" '"$INSTDIR\Uninstall.exe"'

  CreateDirectory "$SMPROGRAMS\Velo"
  CreateShortcut "$SMPROGRAMS\Velo\Velo.lnk" "$INSTDIR\velo.exe"
  CreateShortcut "$SMPROGRAMS\Velo\Uninstall Velo.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\Velo.lnk" "$INSTDIR\velo.exe"

  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  ExecWait 'taskkill /F /IM velo.exe'
  ExecWait 'taskkill /F /IM xray.exe'
  Delete "$INSTDIR\velo.exe"
  Delete "$INSTDIR\xray.exe"
  Delete "$INSTDIR\WinDivert.dll"
  Delete "$INSTDIR\WinDivert64.sys"
  Delete "$INSTDIR\zeltun.dll"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\Velo\Velo.lnk"
  Delete "$SMPROGRAMS\Velo\Uninstall Velo.lnk"
  RMDir "$SMPROGRAMS\Velo"
  Delete "$DESKTOP\Velo.lnk"

  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Velo"
  DeleteRegKey HKCU "Software\Velo"
SectionEnd
