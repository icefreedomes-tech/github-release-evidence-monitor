# Start interactively: close via Ctrl+C. Does not install a Windows service.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:PYTHONDONTWRITEBYTECODE = '1'
python -m release_monitor serve --interval 1800
