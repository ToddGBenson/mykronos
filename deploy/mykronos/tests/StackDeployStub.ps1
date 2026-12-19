<#
    A stand-in for `ssh <alias> '<command>'` to the stack host's deploy tool
    (TheHub #63477), for tests only. It keeps the tool's contract as the ADR
    states it (2.2 grammar, 2.4 output and exit codes): one command string,
    tokens split on single spaces, the verb table, key 2's service allowlist
    (mykronos-* only), a bare 64-hex digest and a 40-hex sha; a bad command
    exits 2 before anything is touched.

    Its world is a JSON file named by STACK_DEPLOY_STUB_STATE:
      alias      the one alias it answers to (anything else: exit 255, as ssh)
      services   per service: pinned, running (hex64), sha, health, busy,
                 last_id, last_outcome
      script     "<verb> <svc>" -> a queue of answers, used in order, else the
                 default (check: ok; deploy: ok and the pin moves; status:
                 the service). An answer: outcome, kind, step, exit (else the
                 outcome's), lines (printed as given instead), apply (move the
                 pin even though the outcome is not ok), drop (the session
                 drops: no line, exit 255, after any apply)
      calls      every call's argument list, appended
#>
$ErrorActionPreference = 'Stop'
$path = $env:STACK_DEPLOY_STUB_STATE
$state = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable
if (-not $state.ContainsKey('calls')) { $state['calls'] = @() }
$argv = @($args | ForEach-Object { "$_" })
$state['calls'] = @($state['calls']) + , @($argv)
function Save-State { $state | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding utf8 }
$exitFor = @{ ok = 0; noop = 0; refused = 3; rolled_back = 4; rollback_failed = 5; busy = 75; error = 1 }

if ($argv.Count -lt 2 -or $argv[-2] -cne $state['alias']) {
    Save-State
    [Console]::Error.WriteLine("ssh: Could not resolve hostname $(if ($argv.Count -ge 2) { $argv[-2] }): No such host is known.")
    exit 255
}
foreach ($opt in @('BatchMode=yes', 'StrictHostKeyChecking=yes')) {
    if ($argv -notcontains $opt) { Save-State; [Console]::Error.WriteLine("stub: the caller did not pin $opt"); exit 255 }
}
$command = $argv[-1]

# The wrapper's tokenizer and the tool's grammar: exit 2, nothing touched.
function Exit-BadInput([string]$Why) { Save-State; [Console]::Error.WriteLine("stack-deploy: bad input: $Why"); exit 2 }
if ($command.Length -gt 200 -or $command -cnotmatch '^[a-z0-9-]+( [a-z0-9-]+)*$') { Exit-BadInput 'not tokens' }
$t = $command.Split(' ')
$verb = $t[0]
if ($verb -cnotin @('check', 'deploy', 'status')) { Exit-BadInput "verb $verb" }
if ($verb -ceq 'status' -and $t.Count -ne 2) { Exit-BadInput 'status takes 2 tokens' }
if ($verb -cne 'status' -and $t.Count -ne 4) { Exit-BadInput "$verb takes 4 tokens" }
$svc = $t[1]
if ($svc -cnotin @('thehub-backend', 'mykronos-backend', 'mykronos-frontend')) { Exit-BadInput "service $svc" }
# Key 2 names only mykronos-*.
if ($svc -cnotlike 'mykronos-*') { Exit-BadInput "key 2 may not name $svc" }
$hex = $null; $sha = $null
if ($verb -cne 'status') {
    $hex = $t[2]; $sha = $t[3]
    if ($hex -cnotmatch '^[0-9a-f]{64}$') { Exit-BadInput 'digest' }
    if ($sha -cnotmatch '^[0-9a-f]{40}$') { Exit-BadInput 'sha' }
}
$s = $state['services'][$svc]

$key = "$verb $svc"
$answer = $null
if ($state.ContainsKey('script') -and $state['script'].ContainsKey($key) -and @($state['script'][$key]).Count -gt 0) {
    $queue = @($state['script'][$key])
    $answer = $queue[0]
    $state['script'][$key] = @($queue | Select-Object -Skip 1)
}

if ($verb -ceq 'status') {
    $line = 'STACK-STATUS ' + ([ordered]@{ v = 1; svc = $svc; pinned_digest = "sha256:$($s['pinned'])"; running_digest = $s['running']
            running_sha = $s['sha']; health = $s['health']; busy = [bool]$s['busy']; last_id = $s['last_id']; last_outcome = $s['last_outcome'] } |
            ConvertTo-Json -Compress)
    if ($answer -and $answer.ContainsKey('lines')) { Save-State; @($answer['lines']) | ForEach-Object { Write-Output $_ }; exit $(if ($answer.ContainsKey('exit')) { $answer['exit'] } else { 0 }) }
    Save-State
    Write-Output $line
    exit 0
}

$outcome = $(if ($answer -and $answer['outcome']) { $answer['outcome'] } elseif ($verb -ceq 'deploy' -and $s['pinned'] -ceq $hex) { 'noop' } else { 'ok' })
$id = "20261219T000000Z-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
$prior = $s['pinned']
$apply = ($verb -ceq 'deploy') -and ($outcome -in @('ok', 'noop') -or ($answer -and $answer['apply']))
if ($apply) {
    $s['pinned'] = $hex; $s['running'] = $hex; $s['sha'] = $sha
}
if ($verb -ceq 'deploy') { $s['last_id'] = $id; $s['last_outcome'] = $outcome }
if ($answer -and $answer['drop']) { Save-State; exit 255 }
$code = $(if ($answer -and $answer.ContainsKey('exit')) { [int]$answer['exit'] } else { $exitFor[$outcome] })
Save-State
if ($answer -and $answer.ContainsKey('lines')) { @($answer['lines']) | ForEach-Object { Write-Output $_ }; exit $code }
Write-Output ('DEPLOY-RESULT ' + ([ordered]@{ v = 1; id = $id; outcome = $outcome; svc = $svc; digest = $hex; sha = $sha
            prior_digest = $prior; step = $(if ($answer) { $answer['step'] } else { $null }); kind = $(if ($answer) { $answer['kind'] } else { $null })
            migrations_applied = 0; dump = $null; timings = @{ pull_s = 0; swap_s = 0; watch_s = 0 } } | ConvertTo-Json -Compress))
exit $code
