[CmdletBinding()]
param([string]$SourceRoot='E:/src-6k-skill/claude/mcp-servers/apitest_MCP',[string]$Node='',[string]$Python='',[string]$DataDirectory='')
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if(-not $DataDirectory){$DataDirectory=Join-Path $projectRoot 'data'}
$runtime=Join-Path ([IO.Path]::GetFullPath($DataDirectory)) 'runtime/apitest'
[void][IO.Directory]::CreateDirectory($runtime)
if(-not $Node){$Node=(Get-Command node.exe -ErrorAction Stop).Source}
if(-not $Python){$Python=Join-Path $projectRoot 'data/runtime/recon/venv/Scripts/python.exe';if(-not(Test-Path -LiteralPath $Python)){$Python=(Get-Command python.exe -ErrorAction Stop).Source}}
if(-not(Test-Path -LiteralPath (Join-Path $SourceRoot 'package-lock.json'))){$SourceRoot=Join-Path $projectRoot 'apitest/sources'}
foreach($file in @('package.json','package-lock.json')){Copy-Item -LiteralPath (Join-Path $SourceRoot $file) -Destination (Join-Path $runtime $file) -Force}
$target=Join-Path $runtime 'node_modules'
if(-not(Test-Path -LiteralPath (Join-Path $target '@modelcontextprotocol/sdk/package.json'))){
 $dependencyRoot=Join-Path $SourceRoot 'node_modules'
 if(-not(Test-Path -LiteralPath $dependencyRoot)){$dependencyRoot=Join-Path $projectRoot 'data/runtime/apitest/node_modules'}
 if(Test-Path -LiteralPath $dependencyRoot){Copy-Item -LiteralPath $dependencyRoot -Destination $target -Recurse}
 else{& npm.cmd ci --prefix $runtime --omit=dev --ignore-scripts;if($LASTEXITCODE -ne 0){throw 'Locked APITest dependency installation failed.'}}
}
$configuration=@{Node=[IO.Path]::GetFullPath($Node);Python=[IO.Path]::GetFullPath($Python);Enabled=$true}
[IO.File]::WriteAllText((Join-Path $runtime 'config.json'),($configuration|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
Write-Output 'APITest isolated runtime prepared from local installed dependencies; no credential or session files copied.'
