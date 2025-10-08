@echo off
title STELLA VISION - STELLA SOLUTIONS (DEV)

echo ================= Shalow / Stella Vision ================
echo  Encerrando processos na porta 5000 (se houver)...
for /f "tokens=5" %%i in ('netstat -aon ^| findstr :5000') do taskkill /f /pid %%i >nul 2>&1

echo Instalando dependencias...
pip install -r requirements.txt

echo Iniciando servidor Flask...
set FLASK_APP=app.py
set FLASK_ENV=development
python app.py
