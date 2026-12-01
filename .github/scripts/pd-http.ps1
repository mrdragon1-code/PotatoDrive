# Small HTTP helpers for the Windows service job. Each call says what the
# server answered when it is not what was expected, so a failure explains
# itself in the log.
$script:PdBase = 'https://127.0.0.1:8443'

function Invoke-Pd {
    param([string[]]$CurlArgs, [string]$What)
    $out = New-TemporaryFile
    $code = curl.exe -ks -o $out -w '%{http_code}' @CurlArgs
    $body = Get-Content -Raw $out
    Remove-Item $out
    if ($code -notmatch '^2') { throw "$What answered HTTP $code`: $body" }
    return $body
}

function Connect-Pd {
    # The body goes from a file, so no shell can change its quotes.
    $body = New-TemporaryFile
    [IO.File]::WriteAllText($body.FullName, '{"name":"ci","password":"correct horse battery staple"}')
    $jar = New-TemporaryFile
    Invoke-Pd -What 'sign in' -CurlArgs @('-c', $jar, '-H', 'Content-Type: application/json', '--data-binary', "@$($body.FullName)", "$PdBase/api/login") | Out-Null
    Remove-Item $body
    return $jar
}

function Get-PdFile {
    param($Jar, [string]$Share, [string]$Path)
    return Invoke-Pd -What "download $Share/$Path" -CurlArgs @('-b', $Jar, "$PdBase/api/shares/$Share/download/$Path")
}

function Send-PdFile {
    param($Jar, [string]$Share, [string]$Path, [string]$Text)
    $f = New-TemporaryFile
    [IO.File]::WriteAllText($f.FullName, $Text)
    Invoke-Pd -What "upload $Share/$Path" -CurlArgs @('-b', $Jar, '-X', 'PUT', '-H', 'Content-Type: application/octet-stream', '--data-binary', "@$($f.FullName)", "$PdBase/api/shares/$Share/files/$Path") | Out-Null
    Remove-Item $f
}

function Wait-Pd {
    foreach ($i in 1..30) {
        curl.exe -ksf "$PdBase/api/server" *> $null
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep 1
    }
    throw 'the server did not answer'
}
