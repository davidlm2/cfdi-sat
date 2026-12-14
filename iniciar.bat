@echo off
cd /d "%~dp0"
set "PY="
py -3 --version >nul 2>&1 && set "PY=py -3"
if not defined PY (
  python --version >nul 2>&1 && set "PY=python"
)
if not defined PY goto :nopython

if not exist ".venv\Scripts\python.exe" (
  echo Preparando entorno ^(solo la primera vez, puede tardar unos minutos^)...
  %PY% -m venv .venv || goto :error
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto :error
)
".venv\Scripts\python.exe" app.py
echo.
pause
goto :eof

:nopython
echo No se encontro Python desde esta ventana.
echo Abre una terminal y prueba:  py --version   y   python --version
echo Si ninguna responde, reinstala Python marcando "Add python.exe to PATH".
pause
goto :eof

:error
echo.
echo No se pudo preparar el entorno. Copia el mensaje de arriba y mandamelo.
pause
