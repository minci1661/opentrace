$ErrorActionPreference = "Stop"
$RepoUrl = "https://github.com/minci1661/opentrace.git"

Write-Host ""
Write-Host "OpenTrace - local check and GitHub upload" -ForegroundColor Cyan
Write-Host "This script will test the project, create a Git commit, and push to:" -ForegroundColor Gray
Write-Host $RepoUrl -ForegroundColor Yellow
Write-Host ""

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.10+ was not found. Install Python from https://www.python.org/downloads/ and enable 'Add Python to PATH'."
}
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git was not found. Install Git from https://git-scm.com/download/win and run this script again."
}

$pyVersion = & python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
$parts = $pyVersion.Split(".")
if ([int]$parts[0] -lt 3 -or ([int]$parts[0] -eq 3 -and [int]$parts[1] -lt 10)) {
    throw "Python 3.10 or newer is required. Found $pyVersion."
}

Write-Host "[1/5] Running project tests..." -ForegroundColor Cyan
& python -m pip install --user "pytest>=8.0"
if ($LASTEXITCODE -ne 0) { throw "Could not install pytest." }
& python -m pytest
if ($LASTEXITCODE -ne 0) { throw "Tests failed. Nothing was uploaded." }

Write-Host "[2/5] Checking Git identity..." -ForegroundColor Cyan
$gitName = (& git config --global user.name 2>$null)
$gitEmail = (& git config --global user.email 2>$null)
if ([string]::IsNullOrWhiteSpace($gitName)) {
    $gitName = Read-Host "Commit author name (this will be visible in Git history)"
    if ([string]::IsNullOrWhiteSpace($gitName)) { throw "A commit author name is required." }
    & git config user.name $gitName
}
if ([string]::IsNullOrWhiteSpace($gitEmail)) {
    $gitEmail = Read-Host "Commit author email (you may use your GitHub noreply email)"
    if ([string]::IsNullOrWhiteSpace($gitEmail)) { throw "A commit author email is required." }
    & git config user.email $gitEmail
}

Write-Host "[3/5] Preparing repository..." -ForegroundColor Cyan
if (-not (Test-Path ".git")) {
    & git init -b main
    if ($LASTEXITCODE -ne 0) { throw "git init failed." }
} else {
    & git branch -M main
}
$remote = (& git remote get-url origin 2>$null)
if ($LASTEXITCODE -eq 0 -and $remote -ne $RepoUrl) {
    throw "An origin remote already exists and points somewhere else: $remote"
}
if ($LASTEXITCODE -ne 0) {
    & git remote add origin $RepoUrl
    if ($LASTEXITCODE -ne 0) { throw "Could not add GitHub remote." }
}

Write-Host "[4/5] Creating commit..." -ForegroundColor Cyan
& git add .
if ($LASTEXITCODE -ne 0) { throw "git add failed." }
& git diff --cached --quiet
if ($LASTEXITCODE -eq 0) {
    Write-Host "No staged changes found. The repository may already be committed." -ForegroundColor Yellow
} else {
    & git commit -m "Initial OpenTrace release: local-first log triage"
    if ($LASTEXITCODE -ne 0) { throw "git commit failed." }
}

Write-Host "[5/5] Uploading to GitHub..." -ForegroundColor Cyan
Write-Host "If GitHub asks you to sign in, complete the browser sign-in." -ForegroundColor Yellow
& git push -u origin main
if ($LASTEXITCODE -ne 0) {
    throw "Push failed. The project is committed locally; check GitHub sign-in and repository access, then run this script again."
}

Write-Host ""
Write-Host "Upload complete: https://github.com/minci1661/opentrace" -ForegroundColor Green
Write-Host "Next: open the repository, confirm the files are visible, and enable Issues if needed." -ForegroundColor Green
