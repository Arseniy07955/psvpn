; SPDX-License-Identifier: GPL-3.0-only
; package.py supplies a private staging directory and an explicit payload list.
Unicode true
ManifestSupportedOS all
ManifestDPIAware true
RequestExecutionLevel user
SetCompressor zlib
CRCCheck force
!include MUI2.nsh
!include x64.nsh
!include WinVer.nsh
!include LogicLib.nsh
!include FileFunc.nsh
!include "${STAGE}\payload.nsh"
Var ResultText
Var Portable
Var Update

Name "PSVPN"
OutFile "${STAGE}\PSVPN-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\PSVPN"
BrandingText "PSVPN ${VERSION}  ·  Windows x64"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "PSVPN"
VIAddVersionKey "CompanyName" "PSVPN contributors"
VIAddVersionKey "FileDescription" "Установка PSVPN для Windows x64"
VIAddVersionKey "FileVersion" "${VERSION}.0"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright 2026 PSVPN contributors · GPL-3.0-only"
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\PSVPN"
!define MUI_ICON "psvpn.ico"
!define MUI_UNICON "psvpn.ico"
!define MUI_WELCOMEPAGE_TITLE "Установка PSVPN ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "Подключите PlayStation или Nintendo Switch через свой VPN на компьютере.$\r$\n$\r$\nВсё для запуска PSVPN уже в комплекте. Мастер проверит сетевой драйвер Npcap. Если его нет, для установки драйвера понадобятся интернет и права администратора.$\r$\n$\r$\nСохранённые профили останутся на месте."
!define MUI_PAGE_CUSTOMFUNCTION_SHOW WelcomeShown
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "PSVPN установлен"
!define MUI_FINISHPAGE_TEXT_LARGE
!define MUI_FINISHPAGE_TEXT "$ResultText"
!define MUI_FINISHPAGE_RUN "$INSTDIR\PSVPN.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Запустить PSVPN"
!define MUI_FINISHPAGE_SHOWREADME
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Создать ярлык на рабочем столе"
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION DesktopShortcut
!insertmacro MUI_PAGE_FINISH
!define MUI_UNCONFIRMPAGE_TEXT_TOP "PSVPN и его ярлыки будут удалены. Подписки и ключи останутся в %LOCALAPPDATA%\PSVPN. Драйвер Npcap сохранится."
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"

Function WelcomeShown
  GetDlgItem $0 $HWNDPARENT 1
  SendMessage $0 ${WM_SETTEXT} 0 "STR:Установить"
FunctionEnd

!macro CheckClosed
  System::Call 'kernel32::OpenMutexW(i 0x100000,i 0,w "Local\ConsoleGateway.Single.10-6-0-2")p.r0'
  ${If} $0 P<> 0
    System::Call 'kernel32::CloseHandle(p r0)'
    MessageBox MB_OK|MB_ICONEXCLAMATION "Сначала закройте PSVPN и повторите попытку." /SD IDOK
    SetErrorLevel 10
    Abort
  ${EndIf}
!macroend

Function .onInit
  ${IfNot} ${IsNativeAMD64}
  ${OrIfNot} ${AtLeastWin10}
    MessageBox MB_OK|MB_ICONSTOP "Для PSVPN нужна Windows 10 или 11 x64." /SD IDOK
    SetErrorLevel 11
    Abort
  ${EndIf}
  SetRegView 64
  ; /S /UPDATE waits for PSVPN to exit, updates in place, skips driver setup and relaunches.
  ; /S /PORTABLE /D=... only extracts and verifies. No shortcuts, registry or driver.
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/UPDATE" $1
  ${IfNot} ${Errors}
    StrCpy $Update 1
  ${EndIf}
  ClearErrors
  ${GetOptions} $0 "/PORTABLE" $1
  ${If} ${Silent}
    ${If} $Update == 1
      StrCpy $INSTDIR "$LOCALAPPDATA\Programs\PSVPN"
      StrCpy $2 0
      wait_close:
        System::Call 'kernel32::OpenMutexW(i 0x100000,i 0,w "Local\ConsoleGateway.Single.10-6-0-2")p.r0'
        ${If} $0 P<> 0
          System::Call 'kernel32::CloseHandle(p r0)'
          IntOp $2 $2 + 1
          ${If} $2 >= 50
            SetErrorLevel 10
            Abort
          ${EndIf}
          Sleep 200
          Goto wait_close
        ${EndIf}
      Return
    ${EndIf}
    ${IfNot} ${Errors}
    ${AndIf} $INSTDIR != "$LOCALAPPDATA\Programs\PSVPN"
      StrCpy $Portable 1
      Return
    ${EndIf}
    SetErrorLevel 13
    Abort
  ${EndIf}
  StrCpy $INSTDIR "$LOCALAPPDATA\Programs\PSVPN"
  !insertmacro CheckClosed
FunctionEnd

Function DesktopShortcut
  CreateShortcut "$DESKTOP\PSVPN.lnk" "$INSTDIR\PSVPN.exe"
FunctionEnd

Function VerifyPackage
  DetailPrint "Проверка файлов PSVPN и контрольных сумм…"
  StrCpy $3 0
  check:
    StrCpy $0 30
    ClearErrors
    ExecWait '"$INSTDIR\PSVPN.exe" --check-package' $0
    ${If} ${Errors}
      StrCpy $0 30
      StrCpy $2 "Windows не запустила PSVPN.exe. Проверьте доступ к приложению и журнал защиты Windows."
      Goto failed
    ${ElseIf} $0 == 0
      Return
    ${EndIf}
    ${If} $0 >= 23
    ${AndIf} $0 <= 28
      ${If} $0 <= 25
        StrCpy $1 "vendor\xray\xray.exe"
      ${Else}
        StrCpy $1 "vendor\psvpn-engine\psvpn-engine.exe"
      ${EndIf}
      IntOp $2 $0 - 23
      IntOp $2 $2 % 3
      ${If} $2 == 0
        StrCpy $2 "Не найден файл $1. Проверьте журнал защиты Windows и повторите установку из исходного файла PSVPN-Setup.exe."
      ${ElseIf} $2 == 1
        StrCpy $2 "Файл $1 пуст или не совпадает с исходной сборкой. Загрузите установщик заново из доверенного источника."
      ${Else}
        ${If} $3 < 3
          IntOp $3 $3 + 1
          Sleep 500
          Goto check
        ${EndIf}
        StrCpy $2 "Не удалось прочитать $1. Закройте приложения, использующие этот файл, и проверьте права доступа."
      ${EndIf}
    ${ElseIf} $0 == 32
      StrCpy $2 "Windows не смогла вычислить контрольную сумму SHA-256. Проверьте системные компоненты Windows."
    ${ElseIf} $0 == 33
      StrCpy $2 "Ошибка проверки файлов PSVPN. Если удалось записать отчёт, он находится в %LOCALAPPDATA%\PSVPN\startup-error.log."
    ${Else}
      IntFmt $1 "0x%08X" $0
      StrCpy $2 "PSVPN.exe завершился при проверке файлов ($1). Проверьте журнал приложений Windows и пришлите фото этой ошибки."
    ${EndIf}
  failed:
    DetailPrint "$2 Код: $0."
    MessageBox MB_RETRYCANCEL|MB_ICONSTOP "PSVPN ${VERSION} · Проверка файлов · Код $0$\r$\n$\r$\n$2" /SD IDCANCEL IDRETRY check
    SetErrorLevel 14
    Abort
FunctionEnd

Section "PSVPN"
  SetOverwrite on
  !insertmacro InstallPayload
  SetOutPath "$INSTDIR"
  Call VerifyPackage
  ${If} $Portable == 1
    Return
  ${EndIf}
  ; Obsolete .NET Framework configuration from installed versions through 1.2.1.
  Delete "$INSTDIR\PSVPN.exe.config"
  Delete "$INSTDIR\licenses\DotNet.txt"
  ClearErrors
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "${ARP}" "DisplayName" "PSVPN"
  WriteRegStr HKCU "${ARP}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${ARP}" "DisplayIcon" "$INSTDIR\PSVPN.exe"
  WriteRegStr HKCU "${ARP}" "Publisher" "PSVPN contributors"
  WriteRegStr HKCU "${ARP}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${ARP}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${ARP}" "EstimatedSize" ${SIZE_KB}
  WriteRegDWORD HKCU "${ARP}" "NoModify" 1
  WriteRegDWORD HKCU "${ARP}" "NoRepair" 1
  ${If} ${Errors}
    MessageBox MB_OK|MB_ICONSTOP "Не удалось зарегистрировать PSVPN для этой учётной записи." /SD IDOK
    SetErrorLevel 15
    Abort
  ${EndIf}
  CreateShortcut "$SMPROGRAMS\PSVPN.lnk" "$INSTDIR\PSVPN.exe"
  ${If} $Update == 1
    Exec '"$INSTDIR\PSVPN.exe" --updated'
    Return
  ${EndIf}
  StrCpy $ResultText 'Подключите ПК и консоль к одному роутеру. Нажмите «Добавить» и вставьте подписку или ключ. Подсказки есть в разделе «Справка».'
  DetailPrint "Проверка Npcap. Если драйвера нет, подтвердите загрузку и пройдите мастер Npcap."
  ClearErrors
  ExecWait '"$INSTDIR\PSVPN.exe" --setup-driver' $0
  ${If} ${Errors}
  ${OrIf} $0 != 0
    StrCpy $ResultText 'Для запуска шлюза потребуется Npcap. В PSVPN нажмите «Установить Npcap» или откройте npcap.com. Добавлять профили и проверять пинг можно уже сейчас.'
    ${If} $0 == 3
      StrCpy $ResultText 'Файл Npcap не прошёл проверку и не был запущен. Скачайте драйвер с npcap.com и нажмите «Проверить снова» в PSVPN.'
    ${ElseIf} $0 == 5
      StrCpy $ResultText 'Для завершения установки Npcap перезагрузите Windows перед запуском шлюза.'
    ${EndIf}
  ${EndIf}
SectionEnd

Function un.onInit
  SetRegView 64
  !insertmacro CheckClosed
FunctionEnd

Section "Uninstall"
  Delete "$DESKTOP\PSVPN.lnk"
  Delete "$SMPROGRAMS\PSVPN.lnk"
  DeleteRegKey HKCU "${ARP}"
  !insertmacro RemovePayload
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
