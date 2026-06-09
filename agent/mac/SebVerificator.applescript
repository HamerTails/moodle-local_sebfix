-- Wrapper macOS qui enregistre le schéma sebverify:// et relaie l'URL au script.
-- AppleScript gère nativement les URL custom via "on open location".
-- Compiler en .app :  osacompile -o SebVerificator.app SebVerificator.applescript
-- puis ajouter CFBundleURLTypes à Info.plist (cf. README-mac.md).

on open location theURL
	set scriptPath to (POSIX path of (path to me)) & "Contents/Resources/verificator-mac.sh"
	try
		do shell script quoted form of scriptPath & " " & quoted form of theURL
	end try
end open location

-- Double-clic (sans URL) = INSTALL, comme verificator.exe sous Windows :
-- l'app se copie dans ~/Applications et enregistre le schéma sebverify://.
on run
	set me_path to POSIX path of (path to me)
	set dest_dir to (POSIX path of (path to home folder)) & "Applications/"
	set dest_app to dest_dir & "SebVerificator.app"
	try
		do shell script "mkdir -p " & quoted form of dest_dir
		if me_path does not start with dest_dir then
			do shell script "rm -rf " & quoted form of dest_app & "; cp -R " & quoted form of me_path & " " & quoted form of dest_app
		end if
		do shell script "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f " & quoted form of dest_app
	end try
	display dialog "Verificator installé. Le protocole sebverify:// est enregistré. Tu peux fermer cette fenêtre." buttons {"OK"} default button "OK"
end run
