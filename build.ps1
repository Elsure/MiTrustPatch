param(
    [string]$AndroidSdk = "D:\Develop\Android_SDK",
    [string]$BuildToolsVersion = "36.0.0",
    [string]$PlatformVersion = "android-35",
    [string]$XposedApiJar = "C:\Users\elsur\HyperGlow\app\libs\XposedBridgeAPI-82.jar",
    [string]$Keystore = "$env:USERPROFILE\.android\debug.keystore",
    [string]$KeystorePass = "android"
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$BuildDir = Join-Path $Root "build"
$ClassesDir = Join-Path $BuildDir "classes"
$DexDir = Join-Path $BuildDir "dex"
$AndroidJar = Join-Path $AndroidSdk "platforms\$PlatformVersion\android.jar"
$BuildTools = Join-Path $AndroidSdk "build-tools\$BuildToolsVersion"

$Aapt2 = Join-Path $BuildTools "aapt2.exe"
$D8 = Join-Path $BuildTools "d8.bat"
$ApkSigner = Join-Path $BuildTools "apksigner.bat"

if (Test-Path $BuildDir) { Remove-Item $BuildDir -Recurse -Force }
New-Item -ItemType Directory -Path $ClassesDir, $DexDir -Force | Out-Null

Write-Host "[1/4] Compiling Java sources..."
$JavaFiles = Get-ChildItem -Path (Join-Path $Root "src") -Recurse -Filter "*.java" | Select-Object -ExpandProperty FullName
& javac --release 11 -cp "$AndroidJar;$XposedApiJar" -d $ClassesDir $JavaFiles
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

Write-Host "[2/4] Converting classes to DEX..."
$ClassFiles = Get-ChildItem -Path $ClassesDir -Recurse -Filter "*.class" | Select-Object -ExpandProperty FullName
& $D8 --min-api 28 --classpath $XposedApiJar --lib $AndroidJar --output $DexDir $ClassFiles
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

Write-Host "[3/4] Packaging APK resources..."
$CompiledRes = Join-Path $BuildDir "compiled_res.zip"
$BaseApk = Join-Path $BuildDir "base.apk"
& $Aapt2 compile --dir (Join-Path $Root "res") -o $CompiledRes
if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }

& $Aapt2 link -o $BaseApk -I $AndroidJar --manifest (Join-Path $Root "AndroidManifest.xml") -A (Join-Path $Root "assets") $CompiledRes
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

python -c "import zipfile; z = zipfile.ZipFile(r'$BaseApk', 'a', zipfile.ZIP_DEFLATED); z.write(r'$DexDir\classes.dex', 'classes.dex'); z.close()"
if ($LASTEXITCODE -ne 0) { throw "Adding classes.dex failed" }

Write-Host "[4/4] Signing MiTrustPatch.apk..."
$OutApk = Join-Path $Root "MiTrustPatch.apk"
& $ApkSigner sign --ks $Keystore --ks-pass "pass:$KeystorePass" --out $OutApk $BaseApk
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

Write-Host "Build succeeded: $OutApk"
