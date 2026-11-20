[CmdletBinding()]
param([string]$SourceRoot='E:/src-6k-skill/claude')
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$destination=Join-Path $projectRoot 'skills/research-workflow/references/library'
$utf8=[Text.UTF8Encoding]::new($false)
$files=@()
foreach($spec in @(@{Source=(Join-Path $SourceRoot '.claude/skills');Name='skills'},@{Source=(Join-Path $SourceRoot 'rules');Name='rules'})){
 foreach($file in Get-ChildItem -LiteralPath $spec.Source -Recurse -File -Filter '*.md'){
  $relative=[IO.Path]::GetRelativePath($spec.Source,$file.FullName)
  if($spec.Name -eq 'skills' -and $relative -match '^(src-report-template|report)[/\\]'){continue}
  if($spec.Name -eq 'rules' -and $relative -eq 'vuln-report-format.md'){continue}
  $files+=@{Source=$file.FullName;Target=(Join-Path (Join-Path $destination $spec.Name) $relative)}
 }
}
$mapping=@{}
foreach($file in $files){$mapping[[IO.Path]::GetFullPath($file.Source)]=$file.Target}
$guide=Join-Path $projectRoot 'skills/research-workflow/references/native-tools.md'
$nativeHelpers=@{}
foreach($name in @('signature_vectors.py','signature_vectors.mjs','race_probe.py')){
 $original=[IO.Path]::GetFullPath((Join-Path $SourceRoot ('.claude/skills/skill/scripts/'+$name)))
 $nativeHelpers[$original]=@{entrypoint=if($name -eq 'race_probe.py'){'-research-helper=race-fixture'}else{'-research-helper=sign'};archive=('research/sources/skills/skill/scripts/'+$name)}
}
$script:missingLinks=[Collections.Generic.List[object]]::new()
function Resolve-ResearchLink([string]$Url,[string]$Original,[string]$Target){
 $urlClean=$Url.Trim().Trim('<','>')
 if($urlClean -match '^(https?://|mailto:|data:|#)'){return $Url}
 $parts=$urlClean.Split('#',2)
 try{$sourcePath=[IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetDirectoryName($Original)) ([Uri]::UnescapeDataString($parts[0]))))}catch{return $Url}
 $anchor=if($parts.Count -gt 1){'#'+$parts[1]}else{''}
 if($mapping.ContainsKey($sourcePath)){$next=$mapping[$sourcePath]}
 else{
  $next=$guide;$anchor=''
  if($nativeHelpers.ContainsKey($sourcePath)){
   $helper=$nativeHelpers[$sourcePath]
   $script:missingLinks.Add(@{source=$Original;reference=$Url;status='native_replacement_available';resolution='native-tools.md; compiled native helper available; original script archived';native_entrypoint=$helper.entrypoint;archived_file=$helper.archive})
  }else{
   $script:missingLinks.Add(@{source=$Original;reference=$Url;status='legacy_link_redirected';resolution='native-tools.md; legacy dependency not imported'})
  }
 }
 return ([IO.Path]::GetRelativePath([IO.Path]::GetDirectoryName($Target),$next).Replace('\','/'))+$anchor
}
$manifestPath=Join-Path $projectRoot 'skills/research-workflow/references/SOURCE_MANIFEST.json'
$pinnedReport=@()
if(Test-Path -LiteralPath $manifestPath){$previous=Get-Content -LiteralPath $manifestPath -Raw|ConvertFrom-Json;$pinnedReport=@($previous.files|Where-Object {$_.file -like 'skills/research-workflow/references/library/skills/report/*' -and $_.source -like 'https://github.com/v-yun/vuln-report-skill/*'})}
$manifest=@($pinnedReport)
foreach($file in $files){
 $content=[IO.File]::ReadAllText($file.Source)
 $originalHash=(Get-FileHash -LiteralPath $file.Source -Algorithm SHA256).Hash.ToLowerInvariant()
 $content=[regex]::Replace($content,'(?s)^\uFEFF?---\r?\n.*?\r?\n---\r?\n','')
 $sourceFile=$file.Source;$targetFile=$file.Target
 $content=[regex]::Replace($content,'\]\((?<url>[^)\r\n]+)\)',[Text.RegularExpressions.MatchEvaluator]{
  param($match)
  return ']('+(Resolve-ResearchLink $match.Groups['url'].Value $sourceFile $targetFile)+')'
 })
 $content=[regex]::Replace($content,'(?m)^(?<prefix>\[[^\]\r\n]+\]:\s*)(?<url>\S+)',[Text.RegularExpressions.MatchEvaluator]{
  param($match)
  return $match.Groups['prefix'].Value+(Resolve-ResearchLink $match.Groups['url'].Value $sourceFile $targetFile)
 })
 $content=[regex]::Replace($content,'sk-(?:ant-|proj-)[A-Za-z0-9_-]{20,}','[REDACTED-CREDENTIAL]')
 $content="> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。"+[Environment]::NewLine+[Environment]::NewLine+$content
 [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file.Target))
 [IO.File]::WriteAllText($file.Target,$content,$utf8)
 $manifest+=@{source=$file.Source;file=[IO.Path]::GetRelativePath($projectRoot,$file.Target).Replace('\','/');original_sha256=$originalHash;adapted_sha256=(Get-FileHash -LiteralPath $file.Target -Algorithm SHA256).Hash.ToLowerInvariant()}
}
$scriptSource=Join-Path $SourceRoot '.claude/skills/skill/scripts'
$scriptDest=Join-Path $projectRoot 'research/sources/skills/skill/scripts'
[void][IO.Directory]::CreateDirectory($scriptDest)
foreach($name in @('signature_vectors.py','signature_vectors.mjs','race_probe.py','test_method_examples.py')){
 Copy-Item -LiteralPath (Join-Path $scriptSource $name) -Destination (Join-Path $scriptDest $name)
 $manifest+=@{source=(Join-Path $scriptSource $name);file=('research/sources/skills/skill/scripts/'+$name);original_sha256=(Get-FileHash -LiteralPath (Join-Path $scriptSource $name)).Hash.ToLowerInvariant();adapted_sha256=(Get-FileHash -LiteralPath (Join-Path $scriptDest $name)).Hash.ToLowerInvariant()}
}
$result=@{source_root=$SourceRoot;files=$manifest;unavailable_legacy_links=@($script:missingLinks.ToArray());notes=@('Local Markdown import excludes retired platform profiles and preserves the pinned upstream report package. No credentials or sessions copied.','unavailable_legacy_links is the historical link-rewrite log, not a current runtime failure list. Entries with native_entrypoint and archived_file have migrated implementations.','Legacy links route to the native tool guide. Native helpers use compiled Go code; archived source assets do not automatically execute.')}
[IO.File]::WriteAllText((Join-Path $projectRoot 'skills/research-workflow/references/SOURCE_MANIFEST.json'),($result|ConvertTo-Json -Depth 8),$utf8)
Write-Output ("Imported "+$files.Count+" Markdown reference files and 4 archived helper sources; no target requests sent.")
