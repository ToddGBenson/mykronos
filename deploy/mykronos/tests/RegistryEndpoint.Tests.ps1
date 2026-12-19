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

    It 'has no environment source: a value nobody sees in the command never picks the registry' {
        $env:MYKRONOS_REGISTRY = 'other.example.test'
        (Get-RegistryEndpoint).Registry | Should -Be 'localhost:5000'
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
    }

    AfterAll {
        Remove-Item -LiteralPath function:global:docker, function:global:Invoke-WebRequest -ErrorAction SilentlyContinue
    }

    BeforeEach {
        $env:MYKRONOS_OPERATOR_CONFIG = Join-Path $TestDrive 'endpoints.psd1'
        Set-RegistrySetting ''
        $global:RegistryCalls = [System.Collections.Generic.List[string]]::new()
        function global:docker {
            $global:RegistryCalls.Add("docker $($args -join ' ')")
            $global:LASTEXITCODE = 0
            if ($args[0] -eq 'images') { return ('a' * 40) }
        }
        function global:Invoke-WebRequest {
            [CmdletBinding()]
            param([string]$Method, [string]$Uri, $Headers, $TimeoutSec)
            $global:RegistryCalls.Add("$Method $Uri")
        }
    }

    It 'the way-back check looks for the images in the setting''s registry, over https' {
        Set-RegistrySetting 'registry.example.test'
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeTrue
        $global:RegistryCalls | Should -Contain "docker images --format {{.Tag}} registry.example.test/mykronos-backend"
        $global:RegistryCalls | Should -Contain "Head https://registry.example.test/v2/mykronos-backend/manifests/$($script:Sha)"
        $global:RegistryCalls | Should -Contain "Head https://registry.example.test/v2/mykronos-frontend/manifests/$($script:Sha)"
        @($global:RegistryCalls | Where-Object { $_ -match 'localhost|127\.0\.0\.1|http://' }) | Should -BeNullOrEmpty
    }

    It 'with no setting it asks today''s registry on 127.0.0.1 over http, as before' {
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeTrue
        $global:RegistryCalls | Should -Contain "Head http://127.0.0.1:5000/v2/mykronos-backend/manifests/$($script:Sha)"
    }

    It 'an unfit setting is "could not ask", asks nothing and prints nothing of it' {
        Set-RegistrySetting 'https://s3cret.example.test'
        $r = Get-RollbackImage -Sha $script:Sha
        $r.Available | Should -BeNullOrEmpty
        $r.Detail | Should -Match 'registry setting'
        $r.Detail | Should -Not -Match 's3cret'
        $global:RegistryCalls | Should -BeNullOrEmpty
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
