@echo off
rem Pawprint VM access one-time setup launcher.
rem Double-click to set up ALL targets (stella / win10 / server).
rem Optional: pass a target name, e.g.  setup-vm.cmd stella
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0.claude\vm\Setup-VmAccess.ps1" %*
