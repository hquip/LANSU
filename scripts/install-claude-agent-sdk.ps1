param([string]$DataDirectory='', [string]$NodePath='')
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if(-not $DataDirectory){$DataDirectory=Join-Path $projectRoot 'data'}
if(-not $NodePath){$NodePath=(Get-Command node.exe -ErrorAction Stop).Source}
$runtimeRoot=Join-Path ([IO.Path]::GetFullPath($DataDirectory)) 'runtime/claude-sdk'
$dependencyRoot=Join-Path $runtimeRoot 'npm'
New-Item -ItemType Directory -Path $dependencyRoot -Force | Out-Null
foreach($name in @('package.json','package-lock.json')){Copy-Item -LiteralPath (Join-Path $projectRoot ('claudesdk/sources/'+$name)) -Destination (Join-Path $dependencyRoot $name) -Force}
Push-Location $dependencyRoot
try{& npm.cmd ci --ignore-scripts --no-audit --no-fund; if($LASTEXITCODE -ne 0){throw 'Claude Agent SDK dependency installation failed.'}}finally{Pop-Location}
$entry=Join-Path $dependencyRoot 'node_modules/@anthropic-ai/claude-agent-sdk/sdk.mjs'
if(-not (Test-Path -LiteralPath $entry -PathType Leaf)){throw 'Official SDK entry point is missing.'}
$configuration=@{node=[IO.Path]::GetFullPath($NodePath);sdk_entry=[IO.Path]::GetFullPath($entry)}
[IO.File]::WriteAllText((Join-Path $runtimeRoot 'config.json'),($configuration|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
Write-Output 'Claude Agent SDK runtime installed. Model credentials remain in the LANSU database.'
