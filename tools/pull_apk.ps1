param(
  [string]$Package = "com.worldcoin",
  [string]$Adb = "C:\Users\Asus\platform-tools\adb.exe",
  [string]$OutDir = "runs\_data\apk"
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $Adb)) {
  $found = Get-ChildItem "C:\Users\Asus\platform-tools\adb.exe", "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $found) { throw "adb not found; set -Adb <path>" }
  $Adb = $found.FullName
}

$devices = (& $Adb devices) | Select-Object -Skip 1 | Where-Object { $_ -match "\sdevice$" }
if (-not $devices) { throw "no device in 'device' state; enable USB debugging and accept the RSA prompt" }
if ($devices.Count -gt 1) { throw "multiple devices connected; keep only one" }
"device: " + ($devices[0] -split "\s+")[0]

$paths = (& $Adb shell pm path $Package) -replace "package:", "" -replace "`r", ""
$paths = $paths | Where-Object { $_ -and $_.Trim() }
if (-not $paths) { throw "$Package not installed on the device" }

New-Item -ItemType Directory -Force $OutDir | Out-Null
$i = 0
foreach ($p in $paths) {
  $name = if ($i -eq 0) { "base.apk" } else { "split-$i.apk" }
  $dest = Join-Path $OutDir $name
  & $Adb pull $p.Trim() $dest | Out-Null
  if ((Test-Path $dest) -and (Get-Item $dest).Length -gt 0) {
    "{0,-14} {1,8:N1} MB  <- {2}" -f $name, ((Get-Item $dest).Length / 1MB), $p.Trim()
  } else {
    "FAILED to pull $p"
  }
  $i++
}
"`n[done] $((Get-ChildItem $OutDir -Filter *.apk).Count) apk(s) in $OutDir"
