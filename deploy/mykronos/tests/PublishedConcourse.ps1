<#
.SYNOPSIS
    TEST STAND-IN for ConcourseRead.ps1 (TheHub #62970): a Concourse in which
    every commit asked about was published.

.DESCRIPTION
    A deploy without -Fast, and a -Restore, pull the digests the publish jobs
    recorded (Get-PublishedDigest, DeployVerdict.ps1). Harnesses that run
    deploy.ps1 whole copy this file into their tree AS ConcourseRead.ps1, so
    the real reader classifies it and nothing reaches the network: for any
    commit, publish-backend #1 and publish-frontend #2 succeeded, and each
    kaniko step printed one line
      pushed 192.0.2.14:5000/mykronos-<image>:<sha> at <digest>
    at sha256:b...b (backend) and sha256:f...f (frontend).
    Never copy the real ConcourseRead.ps1 into a test tree: it reads the
    host's Concourse.
    Used by backend/tests/test_deploy_ratchet_ps1.py and, in this folder,
    DeployDowngrade.Tests.ps1 and DeployRestoreResume.Tests.ps1.

.NOTES
    ASCII only.
#>

$script:ConcourseReadBase = 'http://127.0.0.1:8080'
$script:PublishedSha = $null
$script:PublishedDigest = @{ backend = 'sha256:' + ('b' * 64); frontend = 'sha256:' + ('f' * 64) }

function Read-ConcourseJson {
    param([Parameter(Mandatory = $true)][string]$Path)
    if ($Path -match 'filter=ref:([0-9a-f]{40})$') {
        $script:PublishedSha = $Matches[1]
        return @([pscustomobject]@{ id = 7; version = [pscustomobject]@{ ref = $Matches[1] } })
    }
    if ($Path -like '*/versions/7/input_to') {
        return @(
            [pscustomobject]@{ id = 10; name = '1'; job_name = 'publish-backend'; status = 'succeeded'; end_time = 1 },
            [pscustomobject]@{ id = 11; name = '2'; job_name = 'publish-frontend'; status = 'succeeded'; end_time = 1 })
    }
    if ($Path -match '/builds/(1[01])/plan$') {
        $step = [pscustomobject]@{ id = "k$($Matches[1])"; task = [pscustomobject]@{ name = 'kaniko' } }
        return [pscustomobject]@{ plan = [pscustomobject]@{ id = 'r'; do = @($step) } }
    }
    throw "404 Not Found: $Path"
}

function Read-ConcourseEvents {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The name ConcourseRead.ps1 gives it; DeployVerdict.ps1 calls it.')]
    param([Parameter(Mandatory = $true)][string]$Path)
    if ($Path -match '/builds/(1[01])/events$') {
        $image = $(if ($Matches[1] -eq '10') { 'backend' } else { 'frontend' })
        $line = "pushed 192.0.2.14:5000/mykronos-${image}:$($script:PublishedSha) at $($script:PublishedDigest[$image])`n"
        $ev = @{ data = @{ time = 1; origin = @{ id = "k$($Matches[1])"; source = 'stdout' }; payload = $line }; event = 'log' }
        return "event: event`ndata: $(ConvertTo-Json -InputObject $ev -Compress -Depth 6)`n`nevent: end`ndata: `n"
    }
    throw "404 Not Found: $Path"
}
