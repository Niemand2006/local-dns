@echo off
cd /d "%~dp0..\.."
echo Starte LocalDNS Lizenzkey-Generator (nur lokal unter http://127.0.0.1:8787) ...
go run ./cmd/keygen ui
pause
