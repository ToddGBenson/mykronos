# TheHub #63313: Concourse's URL and CA are one setting (Get-ConcourseEndpoint
# in deploy\OperatorEndpoint.ps1), and Connect-AgentFly.ps1 passes the CA to
# fly login as --ca-cert. Run from the repository root (pwsh 7):
#   pwsh -NoProfile -c "Invoke-Pester deploy/concourse/tests"
# No network and no real fly: Connect-AgentFly.ps1 runs against a stub fly
# (a .cmd that records its arguments) in a copy of the stack under TestDrive.
# Every address is synthetic (example.test names, loopback).

BeforeAll {
    $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
    $script:Helper = Join-Path $script:Root 'deploy\OperatorEndpoint.ps1'
    $script:Saved = @{}
    foreach ($n in 'CONCOURSE_URL', 'CONCOURSE_CA_CERT', 'MYKRONOS_OPERATOR_CONFIG') {
        $script:Saved[$n] = [Environment]::GetEnvironmentVariable($n)
    }
    . $script:Helper

    function Use-TestConcourse {
        param([string]$Url, [string]$Ca, [string]$Config)
        $env:CONCOURSE_URL = $Url
        $env:CONCOURSE_CA_CERT = $Ca
        $env:MYKRONOS_OPERATOR_CONFIG = $(if ($Config) { $Config } else { Join-Path $TestDrive 'no-config.psd1' })
    }

    # A URL with a user name and password in it, built here so no scanner
    # reads a credential-shaped literal in this file. Nothing real.
    $script:CredUrl = 'https://agent' + ':' + 'stub' + '@concourse.example.test'
    $script:Ca = Join-Path $TestDrive 'ca.crt'
    Set-Content -LiteralPath $script:Ca -Value 'not parsed by these tests' -Encoding ascii
}

AfterAll {
    foreach ($n in $script:Saved.Keys) { [Environment]::SetEnvironmentVariable($n, $script:Saved[$n]) }
}

Describe 'Get-ConcourseEndpoint: one setting, today''s address by default' {

    BeforeEach { Use-TestConcourse }

    It 'is today''s loopback address with no CA when nothing is set' {
        $e = Get-ConcourseEndpoint
        $e.Url | Should -Be 'http://127.0.0.1:8080'
        $e.CaCert | Should -Be ''
        $e.Source | Should -Be 'the default'
    }

    It 'reads the pair from the operator''s config file' {
        $config = Join-Path $TestDrive 'endpoints.psd1'
        Set-Content -LiteralPath $config -Encoding ascii -Value (
            "@{ HubLanAddress = '10.0.0.5'; ConcourseUrl = 'https://concourse.example.test/'; ConcourseCaCert = '$($script:Ca)' }")
        Use-TestConcourse -Config $config
        $e = Get-ConcourseEndpoint
        $e.Url | Should -Be 'https://concourse.example.test'
        $e.CaCert | Should -Be (Resolve-Path $script:Ca).ProviderPath
        $e.Source | Should -BeLike '*endpoints.psd1*'
    }

    It 'keeps the default when the config file names no Concourse key' {
        $config = Join-Path $TestDrive 'hub-only.psd1'
        Set-Content -LiteralPath $config -Encoding ascii -Value "@{ HubLanAddress = '10.0.0.5' }"
        Use-TestConcourse -Config $config
        (Get-ConcourseEndpoint).Url | Should -Be 'http://127.0.0.1:8080'
    }

    It 'takes the environment as a PAIR over the file, never mixing the two' {
        $config = Join-Path $TestDrive 'endpoints-ca.psd1'
        Set-Content -LiteralPath $config -Encoding ascii -Value (
            "@{ ConcourseUrl = 'https://concourse.example.test'; ConcourseCaCert = '$($script:Ca)' }")
        Use-TestConcourse -Url 'http://127.0.0.1:8080' -Config $config
        $e = Get-ConcourseEndpoint
        $e.Url | Should -Be 'http://127.0.0.1:8080'
        $e.CaCert | Should -Be '' -Because 'the file''s CA belongs to the file''s URL'
    }

    It 'refuses <Case>' -TestCases @(
        @{ Case = 'a credential in the URL'; Url = 'CRED'; Ca = ''; Says = 'user name or password' }
        @{ Case = 'a path'; Url = 'https://concourse.example.test/ci'; Ca = ''; Says = 'path, a query' }
        @{ Case = 'a query'; Url = 'https://concourse.example.test/?x=1'; Ca = ''; Says = 'path, a query' }
        @{ Case = 'another scheme'; Url = 'ftp://concourse.example.test'; Ca = ''; Says = 'not an absolute http' }
        @{ Case = 'a <...> marker'; Url = 'https://<cc>'; Ca = ''; Says = 'placeholder' }
        @{ Case = 'a documentation address'; Url = 'https://192.0.2.20'; Ca = ''; Says = 'placeholder' }
        @{ Case = 'a CA with plain http'; Url = 'http://127.0.0.1:8080'; Ca = 'CA'; Says = 'not https' }
        @{ Case = 'a CA file that is not there'; Url = 'https://concourse.example.test'; Ca = 'MISSING'; Says = 'does not exist' }
    ) {
        # Pester sets $Url, $Ca and $Says from the case; $Case names it.
        if ($Url -eq 'CRED') { $Url = $script:CredUrl }
        $caPath = switch ($Ca) { 'CA' { $script:Ca } 'MISSING' { Join-Path $TestDrive 'absent.crt' } default { '' } }
        Use-TestConcourse -Url $Url -Ca $caPath
        { Get-ConcourseEndpoint } | Should -Throw "*$Says*"
    }

    It 'never prints a URL that might carry a credential' {
        Use-TestConcourse -Url $script:CredUrl
        $message = try { Get-ConcourseEndpoint; '' } catch { $_.Exception.Message }
        $message | Should -Not -BeLike '*stub@*'
    }

    It 'fails closed on a config file that cannot be read' {
        $config = Join-Path $TestDrive 'broken.psd1'
        Set-Content -LiteralPath $config -Encoding ascii -Value '@{ ConcourseUrl = '
        Use-TestConcourse -Config $config
        { Get-ConcourseEndpoint } | Should -Throw '*cannot be read*'
    }
}

Describe 'Get-FlyCaCertArgument and Resolve-ConcourseLogin' {

    BeforeEach { Use-TestConcourse }

    It 'adds nothing without a CA' {
        @(Get-FlyCaCertArgument -Url 'http://127.0.0.1:8080').Count | Should -Be 0
    }

    It 'is ONE argument, --ca-cert= and the full path, with a CA' {
        $a = @(Get-FlyCaCertArgument -Url 'https://concourse.example.test' -CaCert $script:Ca)
        $a.Count | Should -Be 1
        $a[0] | Should -Be "--ca-cert=$((Resolve-Path $script:Ca).ProviderPath)"
    }

    It 'refuses a CA for an http URL' {
        { Get-FlyCaCertArgument -Url 'http://127.0.0.1:8080' -CaCert $script:Ca } | Should -Throw '*not https*'
    }

    It 'gives a caller''s own -Concourse the setting''s CA only when it is the setting''s URL' {
        Use-TestConcourse -Url 'https://concourse.example.test' -Ca $script:Ca
        (Resolve-ConcourseLogin).CaArgs.Count | Should -Be 1
        (Resolve-ConcourseLogin -Concourse 'https://concourse.example.test/').CaArgs.Count | Should -Be 1
        (Resolve-ConcourseLogin -Concourse 'http://127.0.0.1:8080').CaArgs.Count | Should -Be 0
    }
}

Describe 'Connect-AgentFly.ps1 against a stub fly' {

    BeforeAll {
        # The stack as the script finds it: deploy\concourse\.env beside the
        # script, deploy\OperatorEndpoint.ps1 one level up.
        $script:Stack = Join-Path $TestDrive 'deploy\concourse'
        New-Item -ItemType Directory -Path $script:Stack -Force | Out-Null
        Copy-Item (Join-Path $script:Root 'deploy\concourse\Connect-AgentFly.ps1') $script:Stack
        Copy-Item $script:Helper (Join-Path $TestDrive 'deploy')
        Set-Content -LiteralPath (Join-Path $script:Stack '.env') -Encoding ascii -Value @(
            'CONCOURSE_LOCAL_USER=owner',
            'CONCOURSE_AGENT_USER=agent',
            'CONCOURSE_AGENT_PASSWORD=stub-pw')
        $script:Script = Join-Path $script:Stack 'Connect-AgentFly.ps1'

        # The stub: records every call, answers status/targets/userinfo from
        # files the test writes. `targets` is its first argument; the rest
        # are `--target <name> <command>`.
        $script:Fly = Join-Path $TestDrive 'fly.cmd'
        Set-Content -LiteralPath $script:Fly -Encoding ascii -Value @(
            '@echo off',
            '>>"%FLY_STUB_LOG%" echo %*',
            'if "%1"=="targets" ( if exist "%FLY_STUB_TARGETS%" type "%FLY_STUB_TARGETS%"',
            '  exit /b 0 )',
            'if "%3"=="status" exit /b %FLY_STUB_STATUS%',
            'if "%3"=="userinfo" ( type "%FLY_STUB_USERINFO%"',
            '  exit /b 0 )',
            'exit /b 0')
        $script:UserInfo = Join-Path $TestDrive 'userinfo.json'
        Set-Content -LiteralPath $script:UserInfo -Encoding ascii -Value '{"is_admin":false,"teams":{"main":["pipeline-operator"]}}'
        $script:Targets = Join-Path $TestDrive 'targets.txt'
        $script:Log = Join-Path $TestDrive 'fly.log'

        function Invoke-Connect {
            param([string]$Status = '1', [string]$Held = '', [hashtable]$Arguments = @{})
            Remove-Item -LiteralPath $script:Log, $script:Targets -ErrorAction SilentlyContinue
            if ($Held) { Set-Content -LiteralPath $script:Targets -Encoding ascii -Value "mykronos-agent  $Held  main  Mon, 14 Dec 2026 01:58:41 UTC" }
            $env:FLY_STUB_LOG = $script:Log
            $env:FLY_STUB_STATUS = $Status
            $env:FLY_STUB_TARGETS = $script:Targets
            $env:FLY_STUB_USERINFO = $script:UserInfo
            & $script:Script -Fly $script:Fly @Arguments 6>$null | Out-Null
            return @(if (Test-Path -LiteralPath $script:Log) { Get-Content -LiteralPath $script:Log })
        }
    }

    BeforeEach { Use-TestConcourse }

    It 'logs in to today''s address with no --ca-cert when nothing is set' {
        $calls = Invoke-Connect -Arguments @{ Force = $true }
        $login = @($calls | Where-Object { $_ -like '*login*' })
        $login.Count | Should -Be 1
        $login[0] | Should -BeLike '*--concourse-url http://127.0.0.1:8080 --username agent --password=stub-pw*'
        $login[0] | Should -Not -BeLike '*--ca-cert*'
        $login[0] | Should -Not -BeLike '*--insecure*'
    }

    It 'passes the setting''s CA to fly login as --ca-cert' {
        Use-TestConcourse -Url 'https://concourse.example.test' -Ca $script:Ca
        $calls = Invoke-Connect -Arguments @{ Force = $true }
        $login = @($calls | Where-Object { $_ -like '*login*' })
        $login[0] | Should -BeLike "*--concourse-url https://concourse.example.test --ca-cert=$((Resolve-Path $script:Ca).ProviderPath) --username agent*"
    }

    It 'takes -CaCert from the caller over the setting' {
        $other = Join-Path $TestDrive 'other-ca.crt'
        Set-Content -LiteralPath $other -Value 'x' -Encoding ascii
        $calls = Invoke-Connect -Arguments @{ Force = $true; Concourse = 'https://concourse.example.test'; CaCert = $other }
        @($calls | Where-Object { $_ -like '*login*' })[0] | Should -BeLike "*--ca-cert=$((Resolve-Path $other).ProviderPath)*"
    }

    It 'leaves a valid token that already points at the setting alone' {
        $calls = Invoke-Connect -Status '0' -Held 'http://127.0.0.1:8080'
        @($calls | Where-Object { $_ -like '*login*' }).Count | Should -Be 0
    }

    It 'logs in again when the token is valid but points at the old address' {
        Use-TestConcourse -Url 'https://concourse.example.test' -Ca $script:Ca
        $calls = Invoke-Connect -Status '0' -Held 'http://localhost:8080'
        $login = @($calls | Where-Object { $_ -like '*login*' })
        $login.Count | Should -Be 1
        $login[0] | Should -BeLike '*--concourse-url https://concourse.example.test --ca-cert=*'
    }

    It 'still refuses a login Concourse granted more than pipeline-operator' {
        Set-Content -LiteralPath $script:UserInfo -Encoding ascii -Value '{"is_admin":false,"teams":{"main":["owner"]}}'
        try {
            { Invoke-Connect -Arguments @{ Force = $true } } | Should -Throw '*not pipeline-operator alone*'
        } finally {
            Set-Content -LiteralPath $script:UserInfo -Encoding ascii -Value '{"is_admin":false,"teams":{"main":["pipeline-operator"]}}'
        }
    }

    It 'stops before fly when the setting is unusable' {
        Use-TestConcourse -Url $script:CredUrl
        { Invoke-Connect -Arguments @{ Force = $true } } | Should -Throw '*user name or password*'
        Test-Path -LiteralPath $script:Log | Should -BeFalse
    }
}
