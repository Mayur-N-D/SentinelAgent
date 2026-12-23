param([switch]$Reset)
$ErrorActionPreference='Stop'
$Root=Split-Path -Parent $PSScriptRoot
$Python="$Root\.venv\Scripts\python.exe"
if (!(Test-Path "$Root\.env")) { Copy-Item "$Root\.env.demo.example" "$Root\.env"; Write-Host 'Created .env; edit DATABASE_URL credentials before continuing.' -ForegroundColor Yellow }
$envFile=Get-Content "$Root\.env" | Where-Object { $_ -match '^\s*[^#].+=' }
foreach($line in $envFile){$parts=$line -split '=',2;[Environment]::SetEnvironmentVariable($parts[0],$parts[1])}
if ($env:DEMO_MODE -ne 'true') { throw 'Set DEMO_MODE=true in .env for the demo.' }
if ($env:ENVIRONMENT -in @('prod','production')) { throw 'Refusing to start demo in production.' }
if (!(Test-Path $Python)) { throw 'Python virtual environment missing. Create .venv and install backend requirements first.' }
Push-Location $Root
try {
  $env:PYTHONPATH='backend'
  & $Python -m alembic -c backend/alembic.ini upgrade head
  if($LASTEXITCODE -ne 0){throw 'Alembic migration failed'}
  if ($Reset) { & $Python scripts/reset_demo.py; if($LASTEXITCODE -ne 0){throw 'Demo reset failed'} }
  Start-Process powershell -ArgumentList '-NoExit','-Command',"cd '$Root'; `$env:PYTHONPATH='backend'; .\.venv\Scripts\python.exe -m app.worker"
  Start-Sleep -Seconds 2
  Start-Process powershell -ArgumentList '-NoExit','-Command',"cd '$Root'; `$env:PYTHONPATH='backend'; .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --port 8000"
  Start-Process powershell -ArgumentList '-NoExit','-Command',"cd '$Root\frontend'; npm run dev"
  Write-Host 'Worker, API and frontend launched.' -ForegroundColor Green
  Write-Host 'Run: .\.venv\Scripts\python.exe scripts\preflight.py' -ForegroundColor Cyan
  Write-Host 'API: http://127.0.0.1:8000/docs | UI: http://127.0.0.1:5173' -ForegroundColor Green
} finally { Pop-Location }
