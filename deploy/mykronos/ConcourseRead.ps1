<#
.SYNOPSIS
    Anonymous reads of this host's Concourse, for the stored deploy verdict
    (TheHub #62424). Dot-sourced by DeployVerdict.ps1.

.DESCRIPTION
    The mykronos pipeline is public, so its builds, plans and logs answer
    without a token, and a token is never sent. The address is PINNED to
    loopback and no function takes another: the verdict's trust rests on who
    answers, so a caller cannot point the reader at a listener of its own.
    No proxy is used for the same reason.

    Both reads fail closed. A timeout, a non-2xx answer, a body that is not
    JSON, or an event stream that does not reach `event: end` within its
    time or its size cap throws, and the caller reads a throw as "could not
    ask", which refuses the deploy.

    A separate file so a test can stand a fixture in its place
    (backend/tests/test_deploy_fast_path.py).

.NOTES
    ASCII only. Windows PowerShell 5.1 and pwsh 7 both parse it.
#>

$script:ConcourseReadBase = 'http://127.0.0.1:8080'

function New-ConcourseReadClient {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure constructor: returns an HTTP client and changes no state.')]
    param([int]$TimeoutSec)
    try { Add-Type -AssemblyName System.Net.Http -ErrorAction Stop } catch { Write-Verbose 'System.Net.Http is already loaded.' }
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
    return $client
}

function Get-ConcourseReadUri {
    param([string]$Path)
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
