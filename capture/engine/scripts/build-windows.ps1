[CmdletBinding()]
param([string]$Tags = '', [string]$Output = '')
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
if ($Tags) { throw 'Embedded Windows builds use the reviewed embedui,pcap,windivert profile.' }
if ($Output) { & (Join-Path $projectRoot 'scripts/build-capture.ps1') -Output $Output }
else { & (Join-Path $projectRoot 'scripts/build-capture.ps1') }
