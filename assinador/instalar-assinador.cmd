@echo off
chcp 65001 >nul
title Instalar o Assinador do Consultorio
echo.
echo  Assinador do Consultorio - Receituario Digital
echo  -----------------------------------------------
echo  Este programa liga o sistema do consultorio ao seu certificado digital
echo  (A1 instalado no Windows ou A3 em token/cartao) para assinar receitas.
echo  Ele fica neste computador, liga sozinho com o Windows e so atende este
echo  computador. Nao guarda certificado, senha nem PIN.
echo.
set "DEST=%LOCALAPPDATA%\AssinadorConsultorio"
if not exist "%DEST%" mkdir "%DEST%"
echo  Baixando o assinador...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';[Net.ServicePointManager]::SecurityProtocol='Tls12';Invoke-WebRequest -UseBasicParsing 'https://estevaoaax.github.io/consultorio/assinador/assinador-consultorio.ps1' -OutFile '%DEST%\assinador-consultorio.ps1';if((Get-FileHash '%DEST%\assinador-consultorio.ps1' -Algorithm SHA256).Hash -ne '8CE1CAC2E4A63BA1F0C295A07711C0B1A14F9E52645B0AF17B64019879A2A2CF'){Remove-Item '%DEST%\assinador-consultorio.ps1';throw 'arquivo diferente do esperado'}" || goto erro
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop';$w=New-Object -ComObject WScript.Shell;$l=$w.CreateShortcut([Environment]::GetFolderPath('Startup')+'\Assinador do Consultorio.lnk');$l.TargetPath='powershell.exe';$l.Arguments='-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"%DEST%\assinador-consultorio.ps1\"';$l.WorkingDirectory='%DEST%';$l.WindowStyle=7;$l.Save()" || goto erro
echo  Ligando o assinador...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | ? { $_.CommandLine -like '*assinador-consultorio.ps1*' } | %% { Stop-Process -Id $_.ProcessId -Force }" >nul 2>&1
start "" /min powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%DEST%\assinador-consultorio.ps1"
echo.
echo  Pronto! Volte ao sistema e clique de novo em "Assinar digitalmente".
echo  Se o navegador perguntar se pode acessar dispositivos da rede local, clique em Permitir.
echo.
pause
exit /b 0
:erro
echo.
echo  Nao foi possivel instalar. Confira a internet e tente de novo.
pause
exit /b 1
