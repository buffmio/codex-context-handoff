@echo off
where py >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    py -3 -X utf8 "%~dp0codex-handoff" %*
) else (
    python -X utf8 "%~dp0codex-handoff" %*
)
