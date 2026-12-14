<#
.SYNOPSIS
    Anonymous reads of this host's Concourse, for the stored deploy verdict
    (TheHub #62424). Dot-sourced by DeployVerdict.ps1.

.DESCRIPTION
    The mykronos pipeline is public, so its builds, plans and logs answer
    without a token, and a token is never sent. The verdict's trust rests on
    who answers, so no function takes an address: a caller cannot point the
    reader at a listener of its own. No proxy is used for the same reason.

    WHERE IT READS (TheHub #63313). The address is the operator's one
    Concourse setting (Get-ConcourseEndpoint in deploy\OperatorEndpoint.ps1),
    read ONCE, when this file is dot-sourced: today's loopback address
    unless it is set. Off this host it must be https, verified against the
    setting's CA when one is named (else the system's trust): plain http is
    accepted only on loopback, where nothing on the LAN can answer in
    Concourse's place. An unusable setting does not stop the caller from
    loading; every read throws instead, naming it, which the caller reads as
    "could not ask".

    Both reads fail closed. A timeout, a non-2xx answer, a body that is not
    JSON, or an event stream that does not reach `event: end` within its
    time or its size cap throws, and the caller reads a throw as "could not
    ask", which refuses the deploy.

    A separate file so a test can stand a fixture in its place
    (backend/tests/test_deploy_fast_path.py).

.NOTES
    ASCII only. Windows PowerShell 5.1 and pwsh 7 both parse it. A CA needs
    pwsh 7.3 or later (.NET's chain policy); under 5.1 a CA'd read throws.
#>

. (Join-Path $PSScriptRoot '..\OperatorEndpoint.ps1')

function Test-ConcourseReadLoopback {
    param([string]$Url)
    $uri = [Uri]$Url
    if ($uri.DnsSafeHost -eq 'localhost') { return $true }
    $address = $null
    if (-not [System.Net.IPAddress]::TryParse($uri.DnsSafeHost, [ref]$address)) { return $false }
    return [System.Net.IPAddress]::IsLoopback($address)
}

$script:ConcourseReadBase = '<unusable Concourse setting>'
$script:ConcourseReadCaCert = ''
$script:ConcourseReadError = $null
try {
    $endpoint = Get-ConcourseEndpoint
    if ($endpoint.Url.StartsWith('http://') -and -not (Test-ConcourseReadLoopback $endpoint.Url)) {
        throw "the Concourse URL from $($endpoint.Source) is plain http off this host; the deploy verdict reads Concourse over https only, or on loopback."
    }
    $script:ConcourseReadBase = $endpoint.Url
    $script:ConcourseReadCaCert = $endpoint.CaCert
} catch {
    $script:ConcourseReadError = "the Concourse setting is unusable: $($_.Exception.Message)"
}

function New-ConcourseReadHandler {
    <#
        The HTTP handler every read goes through: no proxy, no redirects,
        and with a CA, a chain that must end at that CA and nowhere else (the
        host name is still checked, and revocation is not: a private CA
        publishes no revocation list, which fly does not check either).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure constructor: returns an HTTP handler and changes no state.')]
    param([string]$CaCert = $script:ConcourseReadCaCert)
    try { Add-Type -AssemblyName System.Net.Http -ErrorAction Stop } catch { Write-Verbose 'System.Net.Http is already loaded.' }
    if (-not $CaCert) {
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.UseProxy = $false
        $handler.AllowAutoRedirect = $false
        return $handler
    }
    # By name, never as a type literal: Windows PowerShell 5.1 has neither.
    $sockets = 'System.Net.Http.SocketsHttpHandler' -as [type]
    $sslOptions = 'System.Net.Security.SslClientAuthenticationOptions' -as [type]
    if (-not $sockets -or -not $sslOptions -or -not $sslOptions.GetProperty('CertificateChainPolicy')) {
        throw 'A Concourse CA needs pwsh 7.3 or later. Run this under pwsh, or put the CA in the Windows trust store and leave ConcourseCaCert empty.'
    }
    $policy = New-Object System.Security.Cryptography.X509Certificates.X509ChainPolicy
    $policy.TrustMode = [System.Security.Cryptography.X509Certificates.X509ChainTrustMode]::CustomRootTrust
    $policy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    $policy.CustomTrustStore.ImportFromPemFile($CaCert)
    if ($policy.CustomTrustStore.Count -lt 1) { throw "no certificate in the Concourse CA file $CaCert" }
    $handler = New-Object System.Net.Http.SocketsHttpHandler
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $handler.SslOptions.CertificateChainPolicy = $policy
    return $handler
}

function New-ConcourseReadClient {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure constructor: returns an HTTP client and changes no state.')]
    param([int]$TimeoutSec)
    $handler = New-ConcourseReadHandler
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    return $client
}

function Get-ConcourseReadUri {
    param([string]$Path)
    if ($script:ConcourseReadError) { throw $script:ConcourseReadError }
    if (-not $Path.StartsWith('/api/v1/')) { throw "not a Concourse API path: $Path" }
    return [Uri]($script:ConcourseReadBase + $Path)
}

function Read-ConcourseJson {
    <#
        GET one Concourse API path and return its JSON. Throws on anything
        but a 2xx answer with a JSON body.
    #>
    param([Parameter(Mandatory = $true)][string]$Path, [int]$TimeoutSec = 30)
    $client = New-ConcourseReadClient -TimeoutSec $TimeoutSec
    try {
        $response = $client.GetAsync((Get-ConcourseReadUri $Path)).GetAwaiter().GetResult()
        $code = [int]$response.StatusCode
        if ($code -lt 200 -or $code -gt 299) { throw "Concourse answered $code for $Path" }
        $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        return ($text | ConvertFrom-Json)
    } finally {
        $client.Dispose()
    }
}

function Read-ConcourseEvents {
    <#
        A build's event stream, as text, up to and including `event: end`.
        Concourse keeps the stream open after the end, so the read stops
        there; a stream that reaches neither the end nor its cap within
        -TimeoutSec, or closes before the end, throws.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Named for the Concourse route it reads, /builds/<id>/events: one stream of events.')]
    param([Parameter(Mandatory = $true)][string]$Path, [int]$TimeoutSec = 30, [long]$Cap = 16MB)
    $client = New-ConcourseReadClient -TimeoutSec ($TimeoutSec + 5)
    $reader = $null
    try {
        $request = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, (Get-ConcourseReadUri $Path))
        $request.Headers.Accept.ParseAdd('text/event-stream')
        $response = $client.SendAsync($request, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        $code = [int]$response.StatusCode
        if ($code -lt 200 -or $code -gt 299) { throw "Concourse answered $code for $Path" }
        $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $reader = New-Object System.IO.StreamReader($stream, [Text.Encoding]::UTF8)
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
        $text = New-Object System.Text.StringBuilder
        while ($true) {
            $left = [int]($deadline - [DateTime]::UtcNow).TotalMilliseconds
            if ($left -le 0) { throw "the event stream $Path did not end within $TimeoutSec s" }
            $next = $reader.ReadLineAsync()
            if (-not $next.Wait($left)) { throw "the event stream $Path did not end within $TimeoutSec s" }
            $line = $next.Result
            if ($null -eq $line) { throw "the event stream $Path closed before its end" }
            [void]$text.Append($line).Append("`n")
            if ($text.Length -gt $Cap) { throw "the event stream $Path passed $Cap characters before its end" }
            if ($line -ceq 'event: end') { return $text.ToString() }
        }
    } finally {
        # The client first: it aborts a read still pending after a timeout,
        # which the reader's own dispose would otherwise complain about.
        $client.Dispose()
        if ($reader) { try { $reader.Dispose() } catch { Write-Verbose "event reader: $($_.Exception.Message)" } }
    }
}
