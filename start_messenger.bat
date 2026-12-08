@echo off
chcp 65001 >nul
title Messenger — http://127.0.0.1:8000/
cd /d "%~dp0"

set "PY="
where py >nul 2>&1
if %errorlevel%==0 set "PY=py -3"
if not defined PY (
    where python >nul 2>&1
    if %errorlevel%==0 set "PY=python"
)
if not defined PY (
    echo Python не найден в PATH.
    echo Установи Python 3 и добавь его в PATH.
    pause
    exit /b 1
)

echo Запуск: %PY% "%~dp0messenger.py" %*
echo Открой http://127.0.0.1:8000/ в браузере.
echo Остановить сервер — Ctrl+C или закрыть это окно.
echo.

rem Браузер откроется через 2 секунды (в отдельном скрытом окне)
start "" /min cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:8000/"

%PY% "%~dp0messenger.py" %*
pause