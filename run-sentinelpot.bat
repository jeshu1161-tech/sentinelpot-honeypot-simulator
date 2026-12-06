@echo off
setlocal
cd /d "%~dp0"

set "JAVA_EXE=C:\Program Files\Java\jdk-17\bin\java.exe"
if not exist "%JAVA_EXE%" set "JAVA_EXE=java"

if not exist "target\honeypot-simulator-0.0.1-SNAPSHOT.jar" (
    echo Executable JAR not found. Please build first with mvn package.
    pause
    exit /b 1
)

echo Starting SentinelPot Honeypot Attack ^& Threat Analysis Simulator...
echo Dashboard URL: http://localhost:8080
echo Press Ctrl+C in this window to stop the server.
echo.

start "" cmd /c "timeout /t 4 /nobreak >nul && start http://localhost:8080"
"%JAVA_EXE%" -jar "target\honeypot-simulator-0.0.1-SNAPSHOT.jar"
pause
