; Traditional Chinese language file for Kanso Windows Installer (Inno Setup 6).

[LangOptions]
LanguageName=繁體中文
LanguageID=$0404
LanguageCodePage=950
DialogFontName=Microsoft JhengHei UI
DialogFontSize=9
WelcomeFontName=Microsoft JhengHei UI
WelcomeFontSize=12
TitleFontName=Microsoft JhengHei UI
TitleFontSize=29
CopyrightFontName=Microsoft JhengHei UI
CopyrightFontSize=9

[Messages]
; *** Application titles
SetupAppTitle=安裝
SetupWindowTitle=安裝 - %1
UninstallAppTitle=解除安裝
UninstallAppFullTitle=解除安裝 %1

; *** Misc. common
InformationTitle=資訊
ConfirmTitle=確認
ErrorTitle=錯誤

; *** SetupLdr messages
SetupLdrStartupMessage=即將安裝 %1，是否繼續？
LdrCannotCreateTemp=無法建立暫存檔案，安裝已中止。
LdrCannotExecTemp=無法在暫存資料夾中執行檔案，安裝已中止。
HelpTextNote=

; *** Startup error messages
LastErrorMessage=%1。%n%n錯誤 %2：%3
SetupFileMissing=安裝目錄中缺少檔案 %1。請解決此問題或取得新的程式副本。
SetupFileCorrupt=安裝檔案已損毀，請取得新的程式副本。
SetupFileCorruptOrWrongVer=安裝檔案已損毀，或與此版本的安裝程式不相容。請取得新的程式副本。
InvalidParameter=命令列中包含無效參數：%n%n%1
SetupAlreadyRunning=安裝程式已在執行中。
WindowsVersionNotSupported=此程式不支援您電腦目前執行的 Windows 版本。
WindowsServicePackRequired=此程式需要 %1 Service Pack %2 或更新版本。
NotOnThisPlatform=此程式無法在 %1 上執行。
OnlyOnThisPlatform=此程式必須在 %1 上執行。
OnlyOnTheseArchitectures=此程式僅可安裝於支援下列處理器架構的 Windows 版本：%n%n%1
AdminPrivilegesRequired=安裝此程式時必須以系統管理員身分登入。
PowerUserPrivilegesRequired=安裝此程式時必須以系統管理員或 Power Users 群組成員身分登入。
SetupAppRunningError=安裝程式偵測到 %1 正在執行中。%n%n請先關閉該程式的所有視窗，再按一下「確定」繼續，或按一下「取消」結束。
UninstallAppRunningError=解除安裝程式偵測到 %1 正在執行中。%n%n請先關閉該程式的所有視窗，再按一下「確定」繼續，或按一下「取消」結束。

; *** Misc. errors
ErrorCreatingDir=安裝程式無法建立目錄「%1」
ErrorTooManyFilesInDir=無法在目錄「%1」中建立檔案，因為該目錄中的檔案過多

; *** Setup common messages
ExitSetupTitle=結束安裝程式
ExitSetupMessage=安裝尚未完成。如果您現在結束，程式將不會被安裝。%n%n您可以稍後再次執行安裝程式以完成安裝。%n%n確定要結束安裝程式嗎？
AboutSetupMenuItem=關於安裝程式(&A)...
AboutSetupTitle=關於安裝程式
AboutSetupMessage=%1 版本 %2%n%3%n%n%1 首頁：%n%4
AboutSetupNote=
TranslatorNote=

; *** Buttons
ButtonBack=< 上一步(&B)
ButtonNext=下一步(&N) >
ButtonInstall=安裝(&I)
ButtonOK=確定
ButtonCancel=取消
ButtonYes=是(&Y)
ButtonYesToAll=全部皆是(&A)
ButtonNo=否(&N)
ButtonNoToAll=全部皆否(&O)
ButtonFinish=完成(&F)
ButtonBrowse=瀏覽(&B)...
ButtonWizardBrowse=瀏覽(&R)...
ButtonNewFolder=新增資料夾(&M)

; *** Select Install Mode dialog
PrivilegesRequiredOverrideTitle=選擇安裝模式
PrivilegesRequiredOverrideInstruction=選擇安裝模式
PrivilegesRequiredOverrideText1=%1 可以為所有使用者安裝（需要系統管理員權限），或僅為您目前使用者安裝。
PrivilegesRequiredOverrideText2=%1 可以僅為您目前使用者安裝，或為所有使用者安裝（需要系統管理員權限）。
PrivilegesRequiredOverrideAllUsers=為所有使用者安裝(&A)
PrivilegesRequiredOverrideAllUsersRecommended=為所有使用者安裝（建議）(&A)
PrivilegesRequiredOverrideCurrentUser=僅為我安裝(&M)
PrivilegesRequiredOverrideCurrentUserRecommended=僅為我安裝（建議）(&M)

; *** "Welcome" wizard page
WelcomeLabel1=歡迎使用 [name] 安裝精靈
WelcomeLabel2=本精靈將在您的電腦上安裝 [name/ver]。%n%n建議您在繼續之前關閉所有其他應用程式。

; *** "License Agreement" wizard page
WizardLicense=授權合約
LicenseLabel=請在繼續之前閱讀以下重要資訊。
LicenseLabel3=請仔細閱讀下列授權合約。在繼續安裝之前，您必須同意此合約的條款。
LicenseAccepted=我同意此合約(&A)
LicenseNotAccepted=我不同意此合約(&D)

; *** "Select Destination Location" wizard page
WizardSelectDir=選擇目標位置
SelectDirDesc=您想將 [name] 安裝到哪裡？
SelectDirLabel3=安裝程式會將 [name] 安裝到以下資料夾中。
SelectDirBrowseLabel=若要繼續，請按一下「下一步」。如果您想選擇其他資料夾，請按一下「瀏覽」。
DiskSpaceGBLabel=至少需要 [gb] GB 的可用磁碟空間。
DiskSpaceMBLabel=至少需要 [mb] MB 的可用磁碟空間。
CannotInstallToNetworkDrive=安裝程式無法安裝至網路磁碟機。
CannotInstallToUNCPath=安裝程式無法安裝至 UNC 路徑。
InvalidPath=您必須輸入包含磁碟機代號的完整路徑，例如：%n%nC:\APP%n%n或以下格式的 UNC 路徑：%n%n\\server\share
InvalidDrive=您選擇的磁碟機或 UNC 共用不存在或無法存取，請重新選擇。
DiskSpaceWarningTitle=磁碟空間不足
DiskSpaceWarning=安裝程式至少需要 %1 KB 的可用空間，但所選磁碟機僅剩 %2 KB 可用。%n%n是否仍要繼續？
DirNameTooLong=資料夾名稱或路徑過長。
InvalidDirName=資料夾名稱無效。
BadDirName32=資料夾名稱不能包含下列任何字元：%n%n%1
DirExistsTitle=資料夾已存在
DirExists=資料夾：%n%n%1%n%n已經存在。是否仍要安裝到該資料夾？
DirDoesntExistTitle=資料夾不存在
DirDoesntExist=資料夾：%n%n%1%n%n不存在。是否要建立該資料夾？

; *** "Select Additional Tasks" wizard page
WizardSelectTasks=選擇其他工作
SelectTasksDesc=您想要執行哪些其他工作？
SelectTasksLabel2=選擇安裝 [name] 時要執行的其他工作，然後按一下「下一步」。

; *** "Ready to Install" wizard page
WizardReady=準備安裝
ReadyLabel1=安裝程式現在已準備好在您的電腦上安裝 [name]。
ReadyLabel2a=按一下「安裝」以繼續此安裝程式；如果您想檢視或變更任何設定，請按一下「上一步」。
ReadyLabel2b=按一下「安裝」以繼續此安裝程式。
ReadyMemoUserInfo=使用者資訊：
ReadyMemoDir=目標位置：
ReadyMemoType=安裝類型：
ReadyMemoComponents=選取的元件：
ReadyMemoGroup=開始功能表資料夾：
ReadyMemoTasks=其他工作：

; *** "Preparing to Install" wizard page
WizardPreparing=正在準備安裝
PreparingDesc=安裝程式正在準備於您的電腦上安裝 [name]。
PreviousInstallNotCompleted=先前程式的安裝/解除安裝尚未完成。您需要重新啟動電腦以完成該安裝。%n%n重新啟動電腦後，請再次執行安裝程式以完成 [name] 的安裝。
CannotContinue=安裝程式無法繼續。請按一下「取消」結束。
ApplicationsFound=下列應用程式正在使用需要由安裝程式更新的檔案。建議允許安裝程式自動關閉這些應用程式。
ApplicationsFound2=下列應用程式正在使用需要由安裝程式更新的檔案。建議允許安裝程式自動關閉這些應用程式。安裝完成後，安裝程式將嘗試重新啟動這些應用程式。
CloseApplications=自動關閉應用程式(&A)
DontCloseApplications=不要關閉應用程式(&D)
ErrorCloseApplications=安裝程式無法自動關閉所有應用程式。建議您在繼續之前關閉所有正在使用需要更新檔案的應用程式。
PrepareToInstallNeedsRestart=安裝程式必須重新啟動您的電腦。重新啟動電腦後，請再次執行安裝程式以完成 [name] 的安裝。%n%n您想現在重新啟動嗎？

; *** "Installing" wizard page
WizardInstalling=正在安裝
InstallingLabel=正在您的電腦上安裝 [name]，請稍候。

; *** "Setup Completed" wizard page
FinishedHeadingLabel=[name] 安裝完成
FinishedLabelNoIcons=安裝程式已在您的電腦上完成了 [name] 的安裝。
FinishedLabel=安裝程式已在您的電腦上完成了 [name] 的安裝。您可以透過已建立的捷徑執行該應用程式。
ClickFinish=按一下「完成」結束安裝程式。
FinishedRestartLabel=為完成 [name] 的安裝，安裝程式必須重新啟動您的電腦。您想現在重新啟動嗎？
FinishedRestartMessage=為完成 [name] 的安裝，安裝程式必須重新啟動您的電腦。%n%n您想現在重新啟動嗎？
ShowReadmeCheck=是，我想檢視讀我檔案
YesRadio=是，立即重新啟動電腦(&Y)
NoRadio=否，我將稍後自行重新啟動電腦(&N)
RunEntryExec=執行 %1
RunEntryShellExec=檢視 %1

; *** Installation status messages
StatusClosingApplications=正在關閉應用程式...
StatusCreateDirs=正在建立目錄...
StatusExtractFiles=正在解壓縮檔案...
StatusCreateIcons=正在建立捷徑...
StatusCreateIniEntries=正在建立 INI 項目...
StatusCreateRegistryEntries=正在建立登錄項目...
StatusRegisterFiles=正在註冊檔案...
StatusSavingUninstall=正在儲存解除安裝資訊...
StatusRunProgram=正在完成安裝...
StatusRestartingApplications=正在重新啟動應用程式...
StatusRollback=正在復原變更...

; *** Uninstall messages
UninstallNotFound=檔案「%1」不存在，無法解除安裝。
UninstallOpenError=無法開啟檔案「%1」，無法解除安裝。
UninstallUnsupportedVer=解除安裝記錄檔「%1」的格式無法被此版本的解除安裝程式辨識，無法解除安裝。
UninstallUnknownEntry=解除安裝記錄中遇到未知項目 (%1)
ConfirmUninstall=確定要完全移除 %1 及其所有元件嗎？
UninstallOnlyOnAdmin=此安裝只能由具備系統管理員權限的使用者解除安裝。
OnlyAdminCanUninstall=此安裝只能由具備系統管理員權限的使用者解除安裝。
UninstallStatusLabel=正在從您的電腦中移除 %1，請稍候。
UninstalledAll=已成功從您的電腦中移除 %1。
UninstalledMost=%1 解除安裝已完成。%n%n部分項目無法被移除，您可以手動刪除它們。
UninstalledAndNeedsRestart=為完成 %1 的解除安裝，必須重新啟動您的電腦。%n%n您想現在重新啟動嗎？
UninstallDataCorrupted=「%1」檔案已損毀，無法解除安裝。
