# SkillMap OWASP Top 10 self-check (Windows PowerShell 5.1+ / PowerShell 7)
#   .\owasp-check.ps1 . -p p2-learner
$py = Get-Command python3 -ErrorAction SilentlyContinue
if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue }
if (-not $py) { Write-Error "Python 3.8+ is required"; exit 2 }
& $py.Source (Join-Path $PSScriptRoot "owasp_check.py") @args
exit $LASTEXITCODE
