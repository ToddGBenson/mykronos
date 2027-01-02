# TheHub #62803. Watch-AutoDeploy reports to the Hub with its own scoped
# credential (hsc_, sent as X-Hub-Credential), not a copy of the Hub's admin
# gate token. Get-HubAuthHeader (AutoDeploy.ps1) chooses the header and the
# file; these tests pin that choice with throwaway files holding made-up
# values. No network. Run from the repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests"

BeforeAll {
    . (Join-Path $PSScriptRoot '..\AutoDeploy.ps1')
    $script:Watcher = Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1'
    $script:FakeScoped = 'hsc_unit-test-not-a-real-credential-62803'
    $script:FakeGate = 'unit-test-not-a-real-gate-token-62803'
}

Describe 'Get-HubAuthHeader: the scoped credential first, never a gate token under its name' {

    BeforeEach {
        $script:Dir = Join-Path ([IO.Path]::GetTempPath()) ('hubauth-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:Dir | Out-Null
        $script:Cred = Join-Path $script:Dir 'job-hub.credential'
        $script:Legacy = Join-Path $script:Dir 'job-hub.token'
    }

    AfterEach {
        Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'sends the scoped credential as X-Hub-Credential and never reads the older file' {
        Set-Content -LiteralPath $script:Cred -Value ("  " + $script:FakeScoped + "`r`n") -NoNewline
        Set-Content -LiteralPath $script:Legacy -Value $script:FakeGate -NoNewline

        $h = Get-HubAuthHeader -CredentialFile $script:Cred -LegacyTokenFile $script:Legacy

        $h.Name | Should -BeExactly 'X-Hub-Credential'
        $h.Value | Should -BeExactly $script:FakeScoped
        $h.Source | Should -Be $script:Cred
        $h.Warning | Should -BeNullOrEmpty
    }

    It 'refuses a credential file that does not hold an hsc_ value, without falling back' {
        Set-Content -LiteralPath $script:Cred -Value $script:FakeGate -NoNewline
        Set-Content -LiteralPath $script:Legacy -Value $script:FakeGate -NoNewline

        { Get-HubAuthHeader -CredentialFile $script:Cred -LegacyTokenFile $script:Legacy } |
            Should -Throw '*does not hold a scoped credential*'
    }

    It 'the refusal never carries the value it refused' {
        Set-Content -LiteralPath $script:Cred -Value $script:FakeGate -NoNewline
        try { Get-HubAuthHeader -CredentialFile $script:Cred; throw 'expected a refusal' }
        catch { $_.Exception.Message | Should -Not -Match ([regex]::Escape($script:FakeGate)) }
    }

    It 'falls back to the older token file only when no credential file exists, and says so' {
        Set-Content -LiteralPath $script:Legacy -Value $script:FakeGate -NoNewline

        $h = Get-HubAuthHeader -CredentialFile $script:Cred -LegacyTokenFile $script:Legacy

        $h.Name | Should -BeExactly 'X-Hub-Token'
        $h.Value | Should -BeExactly $script:FakeGate
        $h.Warning | Should -Match 'no scoped Hub credential'
        $h.Warning | Should -Not -Match ([regex]::Escape($script:FakeGate))
    }

    It 'throws when neither file exists, so the caller says the Hub was not told' {
        { Get-HubAuthHeader -CredentialFile $script:Cred -LegacyTokenFile $script:Legacy } |
            Should -Throw '*no Hub credential*'
    }

    It 'throws on an empty older file' {
        Set-Content -LiteralPath $script:Legacy -Value '   ' -NoNewline
        { Get-HubAuthHeader -CredentialFile $script:Cred -LegacyTokenFile $script:Legacy } |
            Should -Throw '*empty Hub token file*'
    }
}

Describe 'Watch-AutoDeploy.ps1 sends the Hub what Get-HubAuthHeader chose, and nothing else' {

    BeforeAll {
        $tokens = $null; $errors = $null
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Watcher, [ref]$tokens, [ref]$errors)
        $script:ParseErrors = $errors
        $script:InvokeHub = $script:Ast.Find({ param($n)
                $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-Hub' }, $true)
    }

    It 'parses' {
        $script:ParseErrors | Should -BeNullOrEmpty
    }

    It 'Invoke-Hub takes its header from Get-HubAuthHeader, with the credential file first' {
        $body = $script:InvokeHub.Body.Extent.Text
        $body | Should -Match 'Get-HubAuthHeader -CredentialFile \$HubCredentialFile -LegacyTokenFile \$HubTokenFile'
        $body | Should -Match 'Headers = @\{ \$auth\.Name = \$auth\.Value \}'
    }

    It 'names no header literally anywhere, so no path sends the gate token by itself' {
        (Get-Content -LiteralPath $script:Watcher -Raw) | Should -Not -Match "'X-Hub-Token'"
    }

    It 'defaults the credential file to the job''s own name in the agents folder' {
        (Get-Content -LiteralPath $script:Watcher -Raw) |
            Should -Match ([regex]::Escape("'.mykronos-agents\mykronos-auto-deploy-hub.credential'"))
    }

    It 'puts the credential in a header, never in the URL' {
        $body = $script:InvokeHub.Body.Extent.Text
        $body | Should -Match 'Uri = \(\$HubUrl\.TrimEnd\(''/''\) \+ \$Path\)'
        $body | Should -Not -Match 'auth\.Value\s*\)?\s*\+|\?.*auth'
    }
}
