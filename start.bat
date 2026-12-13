@echo off
rem Counter Battery — bait (attacker-facing) + fire-control console (loopback)
rem   bait    : http://0.0.0.0:8081
rem   console : http://127.0.0.1:9090/fire-control   (set CB_CONSOLE_TOKEN to lock it)
cd /d "%~dp0"
python -m counterbattery
