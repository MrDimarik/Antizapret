# Run in Windows PowerShell with a local Go >= 1.23 toolchain and tar.exe.
# Builds offline upgrade kits. No network or service changes on the target.
[CmdletBinding()]
param([ValidateSet("amd64","arm64")][string[]]$Arch=@("amd64","arm64"))
$ErrorActionPreference="Stop"
$root=$PSScriptRoot
$module=Join-Path $root "setup/root/antizapret/native"
$dist=Join-Path $root "dist"
$original=@{}
foreach($key in @('GOTOOLCHAIN','GOWORK','CGO_ENABLED','GOOS','GOARCH')) {
    $original[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
}
function Invoke-ProjectGo {
    & go -C $module @args
    if ($LASTEXITCODE -ne 0) { throw "Go failed: $args" }
}
try {
    $env:GOTOOLCHAIN="local"
    $env:GOWORK="off"
    $env:CGO_ENABLED="0"
    $env:GOOS=$null
    $env:GOARCH=$null
    Invoke-ProjectGo mod verify
    Invoke-ProjectGo test -mod=readonly -count=1 ./...
    Invoke-ProjectGo vet ./...
    $env:GOOS="linux"
    foreach ($cpu in $Arch) {
        $env:GOARCH=$cpu
        $name="antizapret-native-linux-$cpu"
        $kit=Join-Path $dist $name
        $files=@('antizapret-proxy','nft-check','upgrade-native.sh','build-native.sh','NATIVE.md')
        $files+=@('start-proxy.sh','parse.sh','doall.sh','up.sh','client.sh','restore-backup.py','update.sh','health.sh') | ForEach-Object {"setup/root/antizapret/$_"}
        $files+=@('antizapret-health.service','antizapret-health.timer','antizapret-upstream.service','antizapret-adguardhome.service') | ForEach-Object {"setup/etc/systemd/system/$_"}
        New-Item -ItemType Directory -Force -Path "$kit/setup/root/antizapret","$kit/setup/etc/systemd/system" | Out-Null
        Invoke-ProjectGo build -mod=readonly -trimpath -buildvcs=false -ldflags '-s -w' -o "$kit/antizapret-proxy" .
        Invoke-ProjectGo test -c -mod=readonly -tags=nft_integration -trimpath -buildvcs=false -ldflags '-s -w' -o "$kit/nft-check" .
        $hashes=foreach($file in $files) {
            $out=Join-Path $kit $file
            if ($file -notin @('antizapret-proxy','nft-check')) {
                $content=[IO.File]::ReadAllText((Join-Path $root $file)).Replace([string][char]13,'')
                [IO.File]::WriteAllText($out,$content,[Text.UTF8Encoding]::new($false))
            }
            $hash=(Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $file"
        }
        [IO.File]::WriteAllText("$kit/SHA256SUMS",($hashes -join [char]10)+[char]10,[Text.Encoding]::ASCII)
        $members=@($files+@('SHA256SUMS') | ForEach-Object {"$name/$_"})
        & tar.exe -czf "$kit.tar.gz" -C $dist @members
        if($LASTEXITCODE -ne 0) {throw "Unable to package $name"}
        Get-FileHash -LiteralPath "$kit.tar.gz" -Algorithm SHA256 | Format-List
    }
} finally {
    foreach ($key in $original.Keys) {
        [Environment]::SetEnvironmentVariable($key,$original[$key],'Process')
    }
}
