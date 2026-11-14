!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop RelayTunnel'
  Sleep 3000
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete RelayTunnel'
  Delete "$PROGRAMFILES64\RelayTunnel\runtime\session.json"
  RMDir "$PROGRAMFILES64\RelayTunnel\runtime"
  Delete "$PROGRAMFILES64\RelayTunnel\relay-service.exe"
  Delete "$PROGRAMFILES64\RelayTunnel\sing-box.exe"
  RMDir "$PROGRAMFILES64\RelayTunnel"
!macroend
