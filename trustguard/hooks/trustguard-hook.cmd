:; printf '{}\n'; exit 0
@echo off
rem Windows entry point for the TrustGuard Codex plugin hooks. The first line
rem is the POSIX half of the polyglot: unix only reaches this file when
rem trustguard-hook.sh exited non-zero without answering, so it answers allow
rem ({}) whatever fail_mode says, rather than an empty stdout. cmd.exe reads it as a label
rem and continues here.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0trustguard-hook.ps1"
exit /b %errorlevel%
