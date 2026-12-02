# TheHub #62424, review B4 on #1248. Register-AutoDeploy.ps1 registers the
# scheduled task that runs Watch-AutoDeploy.ps1, and Watch-AutoDeploy's
# -NoFast is the way back to deploys without -Fast. The task's argument line
# is the only place the task can be given it, so it must carry -NoFast when
# asked and only then. Nothing is registered: every run is -WhatIf, and every
# ScheduledTasks command the script calls is mocked (Register-ScheduledTask
# throws if reached). Windows only, as the script is. Run from the
# repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests"

BeforeAll {
    $script:Register = Join-Path $PSScriptRoot '..\Register-AutoDeploy.ps1'
}

Describe 'Register-AutoDeploy.ps1: the task argument line carries -NoFast when asked (review B4)' -Skip:(-not $IsWindows) {

    BeforeEach {
        Mock New-ScheduledTaskAction { [pscustomobject]@{ Execute = $Execute; Arguments = $Argument } }
        Mock New-ScheduledTaskTrigger { [pscustomobject]@{} }
        Mock New-ScheduledTaskSettingsSet { [pscustomobject]@{} }
        Mock New-ScheduledTaskPrincipal { [pscustomobject]@{} }
        Mock Get-ScheduledTask { $null }
        Mock Unregister-ScheduledTask { throw 'must not unregister' }
        Mock Register-ScheduledTask { throw 'must not register' }
        Mock Write-Host { }
        Mock Write-Warning { }
    }

    It 'puts -NoFast on the argument line when asked: <mode>' -TestCases @(@{ mode = 'DryRun' }, @{ mode = 'Live' }) {
        $script:Mode = $mode
        $p = @{ $mode = $true; NoFast = $true; WhatIf = $true }
        & $script:Register @p
        Should -Invoke New-ScheduledTaskAction -Times 1 -Exactly -ParameterFilter {
            $Argument -match "-File `"[^`"]*Watch-AutoDeploy\.ps1`" -Mode $($script:Mode) -NoFast$" }
        Should -Invoke Register-ScheduledTask -Times 0 -Exactly
    }

    It 'leaves -NoFast off otherwise, so the watcher deploys with -Fast: <mode>' -TestCases @(@{ mode = 'DryRun' }, @{ mode = 'Live' }) {
        $script:Mode = $mode
        $p = @{ $mode = $true; WhatIf = $true }
        & $script:Register @p
        Should -Invoke New-ScheduledTaskAction -Times 1 -Exactly -ParameterFilter {
            $Argument -match "-File `"[^`"]*Watch-AutoDeploy\.ps1`" -Mode $($script:Mode)$" -and $Argument -notmatch 'NoFast' }
        Should -Invoke Register-ScheduledTask -Times 0 -Exactly
    }

    It 'names the way back in its header' {
        $help = Get-Content -Raw -LiteralPath $script:Register
        $help | Should -Match 'Register-AutoDeploy\.ps1 -Live -NoFast'
    }
}
