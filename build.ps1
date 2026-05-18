param(
    [ValidateSet('all', 'ebpf', 'frontend', 'tauri', 'dev', 'clean')]
    [string]$Target = 'all'
)

function Build-Ebpf {
    Write-Host "Building eBPF modules..." -ForegroundColor Cyan
    Set-Location ebpf
    cargo build --release
    Set-Location ..
    Write-Host "eBPF modules built successfully" -ForegroundColor Green
}

function Build-Frontend {
    Write-Host "Building frontend..." -ForegroundColor Cyan
    npm install
    npm run build
    Write-Host "Frontend built successfully" -ForegroundColor Green
}

function Build-Tauri {
    Write-Host "Building Tauri backend..." -ForegroundColor Cyan
    Set-Location src-tauri
    cargo build --release
    Set-Location ..
    Write-Host "Tauri backend built successfully" -ForegroundColor Green
}

function Run-Dev {
    Write-Host "Starting development server..." -ForegroundColor Cyan
    npm run tauri dev
}

function Clean {
    Write-Host "Cleaning build artifacts..." -ForegroundColor Cyan
    cargo clean
    if (Test-Path dist) { Remove-Item -Recurse -Force dist }
    if (Test-Path node_modules) { Remove-Item -Recurse -Force node_modules }
    Write-Host "Clean completed" -ForegroundColor Green
}

switch ($Target) {
    'all' {
        Build-Ebpf
        Build-Frontend
        Build-Tauri
    }
    'ebpf' { Build-Ebpf }
    'frontend' { Build-Frontend }
    'tauri' {
        Build-Frontend
        Build-Tauri
    }
    'dev' { Run-Dev }
    'clean' { Clean }
}
