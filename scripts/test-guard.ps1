# Host tests of the guard groups' pure logic. With -Serial, the process rules (which need Android headers) also run on that device.
param(
    [string]$JavaHome = $(if ($env:JAVA_HOME) { $env:JAVA_HOME } else { 'D:\Android\Android Studio\jbr' }),
    [string]$Compiler = 'D:\Android\SDK\ndk\llvm-mingw-20220323-ucrt-x86_64\bin\clang++.exe',
    [string]$AndroidCompiler = 'D:\Android\SDK\ndk\30.0.14904198\toolchains\llvm\prebuilt\windows-x86_64\bin\clang++.exe',
    [string]$Serial = ''
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$output = Join-Path $projectRoot 'build\guard-tests'
$source = Join-Path $projectRoot 'app\src\main\java\com\gpucheck\app'
$tests = Join-Path $projectRoot 'tests'
New-Item -ItemType Directory -Force -Path $output | Out-Null

$names = 'GuardVerdict', 'EnvPropertyArea', 'EnvAttestation', 'EnvPolicy', 'EnvSignatures'
$files = $names | ForEach-Object { (Join-Path $source "$_.java"), (Join-Path $tests "${_}Test.java") }
& (Join-Path $JavaHome 'bin\javac.exe') -encoding UTF-8 -d $output $files
if ($LASTEXITCODE -ne 0) { throw 'Guard Java test compilation failed' }
Push-Location $tests
try {
    foreach ($name in $names) {
        & (Join-Path $JavaHome 'bin\java.exe') -ea -cp $output "com.gpucheck.app.${name}Test"
        if ($LASTEXITCODE -ne 0) { throw "$name tests failed: $LASTEXITCODE" }
    }
} finally { Pop-Location }

foreach ($name in 'kernel', 'self') {
    $executable = Join-Path $output "guard_$name.exe"
    & $Compiler -std=c++17 -O1 -Wall -Wextra -Werror -static (Join-Path $tests "guard_${name}_test.cpp") -o $executable
    if ($LASTEXITCODE -ne 0) { throw "guard_$name test compilation failed" }
    & $executable
    if ($LASTEXITCODE -ne 0) { throw "guard_$name tests failed: $LASTEXITCODE" }
}

$binary = Join-Path $output 'guard_process_test'
& $AndroidCompiler --target=aarch64-linux-android26 -std=c++17 -O1 -Wall -Wextra -Werror -static-libstdc++ (Join-Path $tests 'guard_process_test.cpp') -o $binary
if ($LASTEXITCODE -ne 0) { throw 'guard_process test compilation failed' }
if ($Serial) {
    $remote = '/data/local/tmp/guard_process_test'
    & adb -s $Serial push $binary $remote | Out-Null
    & adb -s $Serial shell "chmod 755 $remote && $remote; code=`$?; rm -f $remote; exit `$code"
    if ($LASTEXITCODE -ne 0) { throw "guard_process tests failed: $LASTEXITCODE" }
} else { Write-Host 'guard_process: compiled only; pass -Serial to run it' }
