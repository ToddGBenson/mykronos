# TheHub #63474 (G9b). The registry this host's deploys pull from is ONE
# setting, the operator's (deploy\OperatorEndpoint.ps1, key Registry), with
# today's localhost:5000 as its default. deploy.ps1 -Fast and -Restore take it
# when no -Registry is passed (DeployRestoreResume.Tests.ps1 and
# backend/tests/test_deploy_fast_path.py run them); Auto Deploy's way-back
# check and its watcher read it here. No Docker, no network: every operator
# file is a TestDrive one. Run from the repository root:
#
#     Invoke-Pester deploy/mykronos/tests/RegistryEndpoint.Tests.ps1
#
# ASCII only.

BeforeAll {
    . (Join-Path $PSScriptRoot '..\..\OperatorEndpoint.ps1')
    $script:SavedConfig = $env:MYKRONOS_OPERATOR_CONFIG
    $script:SavedEnvRegistry = $env:MYKRONOS_REGISTRY

    function Set-RegistrySetting {
        param([string]$Value)
        Remove-Item -LiteralPath $env:MYKRONOS_OPERATOR_CONFIG -Force -ErrorAction SilentlyContinue
        if ($Value) {
            Set-Content -LiteralPath $env:MYKRONOS_OPERATOR_CONFIG -Encoding ascii -Value "@{ Registry = '$Value' }"
        }
    }
}

AfterAll {
    $env:MYKRONOS_OPERATOR_CONFIG = $script:SavedConfig
    $env:MYKRONOS_REGISTRY = $script:SavedEnvRegistry
}

Describe 'Get-RegistryEndpoint: one registry setting, https unless it is this host' {

    BeforeEach {
        $env:MYKRONOS_OPERATOR_CONFIG = Join-Path $TestDrive 'endpoints.psd1'
        $env:MYKRONOS_REGISTRY = $null
        Set-RegistrySetting ''
    }

    It 'is today''s localhost:5000, asked on 127.0.0.1 over http, when nothing names another' {
        $e = Get-RegistryEndpoint
        $e.Registry | Should -Be 'localhost:5000'
        $e.ApiBase | Should -Be 'http://127.0.0.1:5000'
        $e.Source | Should -Be 'the default'
    }

    It 'is the operator file''s Registry when it names one' {
        Set-RegistrySetting 'registry.example.test'
        $e = Get-RegistryEndpoint
        $e.Registry | Should -Be 'registry.example.test'
        $e.ApiBase | Should -Be 'https://registry.example.test'
        $e.Source | Should -BeLike '*endpoints.psd1 (Registry)'
    }

    It 'takes -Registry for one run over the file' {
        Set-RegistrySetting 'registry.example.test'
        $e = Get-RegistryEndpoint -Registry 'localhost:5000'
        $e.Registry | Should -Be 'localhost:5000'
        $e.Source | Should -Be 'the -Registry parameter'
    }

    It 'reads no environment variable for the value: MYKRONOS_REGISTRY never picks the registry' {
        $env:MYKRONOS_REGISTRY = 'other.example.test'
        (Get-RegistryEndpoint).Registry | Should -Be 'localhost:5000'
    }

    It 'reads the file MYKRONOS_OPERATOR_CONFIG names, and says which file in Source (review N2)' {
        $other = Join-Path $TestDrive 'other-endpoints.psd1'
        Set-Content -LiteralPath $other -Encoding ascii -Value "@{ Registry = 'reg.example.test:5000' }"
        $env:MYKRONOS_OPERATOR_CONFIG = $other
        $e = Get-RegistryEndpoint
        $e.Registry | Should -Be 'reg.example.test:5000'
        $e.Source | Should -Be "$other (Registry)"
    }

    It 'asks <Value> over plain http: it is this host' -TestCases @(
        @{ Value = 'localhost:5000'; Api = 'http://127.0.0.1:5000' }
        @{ Value = 'LOCALHOST:5000'; Api = 'http://127.0.0.1:5000' }
        @{ Value = '127.0.0.1:5000'; Api = 'http://127.0.0.1:5000' }
        @{ Value = '[::1]:5000'; Api = 'http://[::1]:5000' }
        @{ Value = 'host.docker.internal:5000'; Api = 'http://host.docker.internal:5000' }
    ) {
        param($Value, $Api)
        (Get-RegistryEndpoint -Registry $Value).ApiBase | Should -Be $Api
    }

    It 'asks <Value> over https: it is another host' -TestCases @(
        @{ Value = 'registry.example.test' }
        @{ Value = 'reg.example.test:5000' }
        @{ Value = '198.18.0.5:5000' }
        @{ Value = 'myhost:5000' }
        # A name that starts like loopback is another host.
        @{ Value = '127.evil.example.test' }
    ) {
        param($Value)
        $e = Get-RegistryEndpoint -Registry $Value
        $e.Registry | Should -Be $Value
        $e.ApiBase | Should -Be "https://$Value"
    }

    It 'refuses <Name>, from the file or -Registry, without printing it' -TestCases @(
        @{ Name = 'a scheme'; Value = 'https://s3cret.example.test'; Says = 'scheme' }
        @{ Name = 'a credential'; Value = 'ci:s3cret@registry.example.test'; Says = 'user name' }
        @{ Name = 'a path'; Value = 's3cret.example.test/mykronos'; Says = 'path' }
        @{ Name = 'a query'; Value = 's3cret.example.test?x=1'; Says = 'query' }
        @{ Name = 'inner whitespace'; Value = 's3cret .example.test'; Says = 'whitespace' }
        @{ Name = 'a port out of range'; Value = 's3cret.example.test:70000'; Says = 'port out of range' }
        @{ Name = 'port zero'; Value = 's3cret.example.test:0'; Says = 'port out of range' }
        @{ Name = 'a bare name docker sends to Docker Hub'; Value = 's3cret'; Says = 'Docker Hub' }
        @{ Name = 'an empty label'; Value = 's3cret..example.test'; Says = 'not host\[:port\]' }
        @{ Name = 'a placeholder marker'; Value = '<s3cret>'; Says = 'placeholder' }
        @{ Name = 'a documentation address'; Value = '192.0.2.10:5000'; Says = 'placeholder' }
    ) {
        param($Name, $Value, $Says)
        { Get-RegistryEndpoint -Registry $Value } | Should -Throw -ExpectedMessage "*the -Registry parameter*"
        try { Get-RegistryEndpoint -Registry $Value } catch { $_.Exception.Message | Should -Match $Says; $_.Exception.Message | Should -Not -Match 's3cret|192\.0\.2' }
        Set-RegistrySetting $Value
        try { Get-RegistryEndpoint; throw 'accepted' } catch {
            $_.Exception.Message | Should -Match 'endpoints\.psd1 \(Registry\)'
            $_.Exception.Message | Should -Not -Match 's3cret|192\.0\.2'
        }
    }

    It 'an unreadable operator file is an error, not the default' {
        Set-Content -LiteralPath $env:MYKRONOS_OPERATOR_CONFIG -Encoding ascii -Value '@{ Registry = '
        { Get-RegistryEndpoint } | Should -Throw -ExpectedMessage '*cannot be read*'
    }
}

Describe 'Auto Deploy reads the same setting (TheHub #63474)' {

    BeforeAll {
        . (Join-Path $PSScriptRoot '..\AutoDeploy.ps1')
        $script:Sha = 'a' * 40
        $script:BackendDigest = 'sha256:' + ('b' * 64)
        $script:FrontendDigest = 'sha256:' + ('c' * 64)
    }

    BeforeEach {
        $env:MYKRONOS_OPERATOR_CONFIG = Join-Path $TestDrive 'endpoints.psd1'
        Set-RegistrySetting ''
        $script:RegistryCalls = [System.Collections.Generic.List[string]]::new()
        # $null: every `docker images` answers the running sha. A hashtable:
        # the local tags of each <registry>/<image>, and the RepoDigests of
        # each <registry>/<image>:<tag>.
        $script:LocalTags = $null
        $script:RepoDigests = @{}
        # Manifest URLs the registry answers 404.
        $script:Absent = @()
        # [review B3] Pester's Mock, scoped to this Describe, never a
        # function:global: fake: a global docker or Invoke-WebRequest outlives
        # this file in the session (Remove-Item -LiteralPath function:global:x
        # removes nothing) and answered DeployWatch.Tests.ps1's reads.
        Mock docker {
            $a = $args -join ' '
            $script:RegistryCalls.Add("docker $a")
            $global:LASTEXITCODE = 0
            if ($args[0] -eq 'images') {
                if ($null -eq $script:LocalTags) { return ('a' * 40) }
                return @($script:LocalTags[[string]$args[-1]])
            }
            if ($args[0] -eq 'image' -and $args[1] -eq 'inspect' -and $a -like '*RepoDigests*') {
                return @($script:RepoDigests[[string]$args[-1]])
            }
        }
        Mock Invoke-WebRequest {
            $script:RegistryCalls.Add("$Method $Uri")
            if ($script:Absent -contains $Uri) {
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::NotFound)
                throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('404 Not Found', $response)
            }
        }
    }

    It 'the way-back check looks for the images in the setting''s registry, over https' {
        Set-RegistrySetting 'registry.example.test'
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeTrue
        $script:RegistryCalls | Should -Contain "docker images --format {{.Tag}} registry.example.test/mykronos-backend"
        $script:RegistryCalls | Should -Contain "Head https://registry.example.test/v2/mykronos-backend/manifests/$($script:Sha)"
        $script:RegistryCalls | Should -Contain "Head https://registry.example.test/v2/mykronos-frontend/manifests/$($script:Sha)"
        @($script:RegistryCalls | Where-Object { $_ -match 'localhost|127\.0\.0\.1|http://' }) | Should -BeNullOrEmpty
    }

    It 'with no setting it asks today''s registry on 127.0.0.1 over http, as before' {
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeTrue
        $script:RegistryCalls | Should -Contain "Head http://127.0.0.1:5000/v2/mykronos-backend/manifests/$($script:Sha)"
        # One name, one lookup per image, asked by tag: nothing else changes.
        @($script:RegistryCalls | Where-Object { $_ -like 'docker images *' }).Count | Should -Be 2
        @($script:RegistryCalls | Where-Object { $_ -like '*RepoDigests*' }) | Should -BeNullOrEmpty
    }

    # [review N1] deploy.ps1 tags the sha it ran under the registry setting
    # of that day ("<Registry>/<image>:<sha>"). After the setting moves (G9
    # runbook step 2) the sha production runs is tagged only under today's
    # name until a deploy runs under the new one, and the way-back check
    # froze Auto Deploy on rollback_unavailable. The previous name is searched
    # too, and the new registry is asked for the image's DIGEST (what a
    # -Restore pulls by), not for a tag the copy may not carry.
    It 'after the setting moves, finds the running sha under today''s name and asks the new registry for its digests' {
        Set-RegistrySetting 'registry.example.test'
        $script:LocalTags = @{
            'registry.example.test/mykronos-backend'  = @()
            'registry.example.test/mykronos-frontend' = @()
            'localhost:5000/mykronos-backend'         = @($script:Sha)
            'localhost:5000/mykronos-frontend'        = @($script:Sha)
        }
        $script:RepoDigests = @{
            "localhost:5000/mykronos-backend:$($script:Sha)"  = @("localhost:5000/mykronos-backend@$($script:BackendDigest)")
            "localhost:5000/mykronos-frontend:$($script:Sha)" = @("localhost:5000/mykronos-frontend@$($script:FrontendDigest)")
        }
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeTrue
        $r.Tag | Should -Be $script:Sha
        $script:RegistryCalls | Should -Contain "Head https://registry.example.test/v2/mykronos-backend/manifests/$($script:BackendDigest)"
        $script:RegistryCalls | Should -Contain "Head https://registry.example.test/v2/mykronos-frontend/manifests/$($script:FrontendDigest)"
        @($script:RegistryCalls | Where-Object { $_ -match '^Head (?!https://registry\.example\.test/)' }) | Should -BeNullOrEmpty
    }

    It 'after the setting moves, a digest the new registry does not hold is no way back' {
        Set-RegistrySetting 'registry.example.test'
        $script:LocalTags = @{
            'registry.example.test/mykronos-backend' = @()
            'localhost:5000/mykronos-backend'        = @($script:Sha)
        }
        $script:RepoDigests = @{
            "localhost:5000/mykronos-backend:$($script:Sha)" = @("localhost:5000/mykronos-backend@$($script:BackendDigest)")
        }
        $script:Absent = @("https://registry.example.test/v2/mykronos-backend/manifests/$($script:BackendDigest)")
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeFalse
        $r.Detail | Should -Match 'registry has no mykronos-backend@sha256'
    }

    It 'after the setting moves, an image under today''s name with no digest is no way back' {
        Set-RegistrySetting 'registry.example.test'
        $script:LocalTags = @{
            'registry.example.test/mykronos-backend' = @()
            'localhost:5000/mykronos-backend'        = @($script:Sha)
        }
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeFalse
        $r.Detail | Should -Match 'no digest'
        @($script:RegistryCalls | Where-Object { $_ -like 'Head *' }) | Should -BeNullOrEmpty
    }

    # [review N9] After a -Restore under the new name, deploy.ps1 tags the
    # restored sha "<new registry>/<image>:<sha>", but the registry may hold
    # its digest and no <sha> tag (the move's copy is by digest). The check
    # asks by the digest the pull recorded, which is what -Restore pulls by.
    It 'after a restore under the new name, asks the new registry by the recorded digest, not by a tag it may not hold' {
        Set-RegistrySetting 'registry.example.test'
        $script:LocalTags = @{
            'registry.example.test/mykronos-backend'  = @($script:Sha)
            'registry.example.test/mykronos-frontend' = @($script:Sha)
        }
        $script:RepoDigests = @{
            "registry.example.test/mykronos-backend:$($script:Sha)"  = @("registry.example.test/mykronos-backend@$($script:BackendDigest)")
            "registry.example.test/mykronos-frontend:$($script:Sha)" = @("registry.example.test/mykronos-frontend@$($script:FrontendDigest)")
        }
        $script:Absent = @(
            "https://registry.example.test/v2/mykronos-backend/manifests/$($script:Sha)",
            "https://registry.example.test/v2/mykronos-frontend/manifests/$($script:Sha)"
        )
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeTrue
        $r.Tag | Should -Be $script:Sha
        $script:RegistryCalls | Should -Contain "Head https://registry.example.test/v2/mykronos-backend/manifests/$($script:BackendDigest)"
        $script:RegistryCalls | Should -Contain "Head https://registry.example.test/v2/mykronos-frontend/manifests/$($script:FrontendDigest)"
        @($script:RegistryCalls | Where-Object { $_ -like "Head *manifests/$($script:Sha)" }) | Should -BeNullOrEmpty
    }

    It 'after a restore under the new name, a recorded digest the registry does not hold is still no way back' {
        Set-RegistrySetting 'registry.example.test'
        $script:LocalTags = @{ 'registry.example.test/mykronos-backend' = @($script:Sha) }
        $script:RepoDigests = @{
            "registry.example.test/mykronos-backend:$($script:Sha)" = @("registry.example.test/mykronos-backend@$($script:BackendDigest)")
        }
        $script:Absent = @("https://registry.example.test/v2/mykronos-backend/manifests/$($script:BackendDigest)")
        $r = Get-RollbackImage -Sha $script:Sha -Images @('mykronos-backend')
        $r.Available | Should -BeFalse
        $r.Detail | Should -Match 'registry has no mykronos-backend@sha256'
    }

    # [review N10] A RepoDigests entry goes into the manifest URL only as
    # sha256:<64 lowercase hex>. Anything else is refused before any request:
    # no way back, nothing asked (fail closed).
    It 'refuses a recorded digest that is not sha256 and 64 lowercase hex (<Case>), asking nothing' -TestCases @(
        @{ Case = 'today''s name, a path in it'; Under = 'localhost:5000'; Bad = 'sha256:../../_catalog?x=' }
        @{ Case = 'today''s name, 63 hex'; Under = 'localhost:5000'; Bad = 'sha256:' + ('b' * 63) }
        @{ Case = 'the new name, a path in it'; Under = 'registry.example.test'; Bad = 'sha256:../../_catalog?x=' }
        @{ Case = 'the new name, upper-case hex'; Under = 'registry.example.test'; Bad = 'sha256:' + ('B' * 64) }
    ) {
        param($Case, $Under, $Bad)
        Set-RegistrySetting 'registry.example.test'
        $script:LocalTags = @{ 'registry.example.test/mykronos-backend' = @() }
        $script:LocalTags["$Under/mykronos-backend"] = @($script:Sha)
        $script:RepoDigests = @{ "$Under/mykronos-backend:$($script:Sha)" = @("$Under/mykronos-backend@$Bad") }
        $r = Get-RollbackImage -Sha $script:Sha -Images @('mykronos-backend')
        $r.Available | Should -BeFalse
        $r.Detail | Should -Match 'not sha256:<64 hex>'
        $r.Detail | Should -Not -Match '_catalog'
        @($script:RegistryCalls | Where-Object { $_ -like 'Head *' }) | Should -BeNullOrEmpty
    }

    It 'after the setting moves, the sha under neither name is no way back, naming both' {
        Set-RegistrySetting 'registry.example.test'
        $script:LocalTags = @{}
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeFalse
        $r.Detail | Should -Match 'registry\.example\.test/mykronos-backend'
        $r.Detail | Should -Match 'localhost:5000/mykronos-backend'
    }

    It 'an unfit setting is "could not ask", asks nothing and prints nothing of it' {
        Set-RegistrySetting 'https://s3cret.example.test'
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeNullOrEmpty
        $r.Detail | Should -Match 'registry setting'
        $r.Detail | Should -Not -Match 's3cret'
        $script:RegistryCalls | Should -BeNullOrEmpty
    }

    It 'the watcher and deploy.ps1 default to the setting, not to a registry of their own' {
        $watch = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1') -Raw
        $deploy = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\deploy.ps1') -Raw
        $auto = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\AutoDeploy.ps1') -Raw
        foreach ($text in @($watch, $deploy, $auto)) {
            $text | Should -Not -Match '\$Registry\s*=\s*[''"]localhost:5000[''"]'
        }
        $watch | Should -Match '\$Registry = \(Get-RegistryEndpoint -Registry \$Registry\)\.Registry'
        $deploy | Should -Match 'Get-RegistryEndpoint -Registry \$Registry'
    }
}

Describe 'The fakes above stay inside their Describe (review B3)' {

    It 'leaves no docker or Invoke-WebRequest function in the session' {
        Get-Command docker -CommandType Function -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Get-Command Invoke-WebRequest -CommandType Function -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
    }
}

Describe 'The watcher records an unfit registry setting as a skip (TheHub #63474, review N7)' {

    It 'writes a registry_setting skip and a streak, exits 3, and prints nothing of the value' {
        $state = Join-Path $TestDrive 'auto-deploy'
        $config = Join-Path $TestDrive 'endpoints-watch.psd1'
        Set-Content -LiteralPath $config -Encoding ascii -Value "@{ Registry = 'https://s3cret.example.test' }"
        $pwsh = (Get-Process -Id $PID).Path
        $watch = Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1'
        $saved = $env:MYKRONOS_OPERATOR_CONFIG
        try {
            $env:MYKRONOS_OPERATOR_CONFIG = $config
            $out = & $pwsh -NoProfile -NonInteractive -File $watch -Mode DryRun -StateDir $state `
                -HubTokenFile (Join-Path $TestDrive 'no-token') -TheHubLockDir (Join-Path $TestDrive 'no-lock') 2>&1
            $code = $LASTEXITCODE
        } finally {
            $env:MYKRONOS_OPERATOR_CONFIG = $saved
        }
        $said = ($out | ForEach-Object { "$_" }) -join [Environment]::NewLine
        $code | Should -Be 3 -Because $said
        $jsonl = Join-Path $state 'decisions.jsonl'
        $jsonl | Should -Exist
        $entry = Get-Content -LiteralPath $jsonl | Select-Object -Last 1 | ConvertFrom-Json
        $entry.event | Should -Be 'decision'
        $entry.action | Should -Be 'Skip'
        $entry.reason | Should -Be 'registry_setting'
        $entry.detail | Should -Match 'endpoints-watch\.psd1 \(Registry\)'
        (Join-Path $state 'streak.json') | Should -Exist
        ((Get-Content -LiteralPath $jsonl -Raw) + $said) | Should -Not -Match 's3cret'
    }
}
