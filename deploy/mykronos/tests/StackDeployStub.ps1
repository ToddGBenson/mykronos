<#
    A stand-in for `ssh <alias> '<command>'` to the stack host's deploy tool
    (TheHub #63477), for tests only. It answers in the tool's REAL shapes, as
    TheHub's deploy-tool/ and docs/runbooks/stack-deploy.md give them (read at
    TheHub develop ce28ef2c), because the caller was first written against
    names nobody emits (last_id, last_outcome):

      - one command string, tokens split on single spaces, the verb table,
        key 2's service allowlist (mykronos-* only), a bare 64-hex digest and
        a 40-hex sha. What the forced command refuses it says itself: step
        `ssh`, id and svc null, timings {}; exit 2 for the grammar, 3 for
        key_scope.
      - DEPLOY-RESULT with the tool's twelve keys, digests as bare hex.
      - STACK-STATUS with its twelve keys in order: `last` nested, `busy` for
        the HOST's one lock, `in_progress` null or whole, `drift`,
        `running_dirty` (always null for these services).
      - `last` is per service and a `check` overwrites it too. A busy answer
        and a line the wrapper wrote do not.

    Its world is a JSON file named by STACK_DEPLOY_STUB_STATE:
      alias        the one alias it answers to (anything else: exit 255, as ssh)
      services     per service: pinned, running (hex64), sha (of what runs),
                   health, last (the nested object, or absent), and drift to
                   claim one that is not what the two digests say
      busy         the host's lock is held (a deploy then answers busy)
      in_progress  what status reports while busy, or absent
      script       "<verb> <svc>" -> a queue of answers, used in order, else
                   the default (check: ok; deploy: ok and the pin moves;
                   status: the service). An answer for check or deploy:
                     outcome, kind, step  the tool's own answer
                     wrapper, ssh   a KIND: that layer's own line instead (id
                                    null, timings {}); `outcome` (default
                                    error) and `exit`; the tool never ran
                     apply          the swap happened although not ok
                     killed         the tool died after its swap: the new
                                    digest runs, the pin and `last` do not
                                    move, the session drops
                     drop           the session drops after the call ended
                     unsent         the session drops before the host ran it
                     superseded_by  a hex64 that runs now (someone else's)
                     then_runs      a hex64 someone put there after the call
                                    ended and wrote its `last`
                     lines, exit    printed or used as given
                   and for status:
                     set            fields of the line to replace
                     failed         every value null, exit 1
                     wrapper, ssh   as above
                     lines, exit    printed or used as given
      calls        every call's argument list, appended
#>
$ErrorActionPreference = 'Stop'
$path = $env:STACK_DEPLOY_STUB_STATE
$state = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable
if (-not $state.ContainsKey('calls')) { $state['calls'] = @() }
$argv = @($args | ForEach-Object { "$_" })
$state['calls'] = @($state['calls']) + , @($argv)
function Save-State { $state | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding utf8 }
$exitFor = @{ ok = 0; noop = 0; refused = 3; rolled_back = 4; rollback_failed = 5; busy = 75; error = 1 }
$now = '2026-12-30T00:00:00Z'

if ($argv.Count -lt 2 -or $argv[-2] -cne $state['alias']) {
    Save-State
    [Console]::Error.WriteLine("ssh: Could not resolve hostname $(if ($argv.Count -ge 2) { $argv[-2] }): No such host is known.")
    exit 255
}
foreach ($opt in @('BatchMode=yes', 'StrictHostKeyChecking=yes')) {
    if ($argv -notcontains $opt) { Save-State; [Console]::Error.WriteLine("stub: the caller did not pin $opt"); exit 255 }
}
$command = $argv[-1]

# A line one of the two layers in front of the tool writes itself: it knows no
# id, service or digest, and has no timings.
function Exit-Layer([string]$Layer, [string]$Outcome, [string]$Kind, [int]$Code) {
    Save-State
    Write-Output ('DEPLOY-RESULT {"v":1,"id":null,"outcome":"' + $Outcome + '","svc":null,"digest":null,"sha":null,"prior_digest":null,' +
        '"step":"' + $Layer + '","kind":"' + $Kind + '","migrations_applied":0,"dump":null,"timings":{}}')
    exit $Code
}

# The forced command's tokenizer and verb table: nothing past it was touched.
if ($command.Length -gt 255 -or $command -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._:-]*( [A-Za-z0-9][A-Za-z0-9._:-]*)*$') { Exit-Layer 'ssh' 'refused' 'bad_char' 2 }
$t = $command.Split(' ')
$verb = $t[0]
if ($verb -cnotin @('check', 'deploy', 'status')) { Exit-Layer 'ssh' 'refused' 'unknown_verb' 2 }
if ($t.Count -ne $(if ($verb -ceq 'status') { 2 } else { 4 })) { Exit-Layer 'ssh' 'refused' 'wrong_argument_count' 2 }
$svc = $t[1]
if ($svc -cnotin @('thehub-backend', 'mykronos-backend', 'mykronos-frontend')) { Exit-Layer 'ssh' 'refused' 'unknown_service' 2 }
$hex = $null; $sha = $null
if ($verb -cne 'status') {
    $hex = $t[2]; $sha = $t[3]
    if ($hex -cnotmatch '^[0-9a-f]{64}$') { Exit-Layer 'ssh' 'refused' 'bad_digest' 2 }
    if ($sha -cnotmatch '^[0-9a-f]{40}$') { Exit-Layer 'ssh' 'refused' 'bad_sha' 2 }
}
# Key 2 names only mykronos-*.
if ($svc -cnotlike 'mykronos-*') { Exit-Layer 'ssh' 'refused' 'key_scope' 3 }
$s = $state['services'][$svc]

$key = "$verb $svc"
$answer = @{}
if ($state.ContainsKey('script') -and $state['script'].ContainsKey($key) -and @($state['script'][$key]).Count -gt 0) {
    $queue = @($state['script'][$key])
    $answer = $queue[0]
    $state['script'][$key] = @($queue | Select-Object -Skip 1)
}
foreach ($layer in @('wrapper', 'ssh')) {
    if ($answer[$layer]) {
        $o = $(if ($answer['outcome']) { $answer['outcome'] } else { 'error' })
        Exit-Layer $layer $o $answer[$layer] $(if ($answer.ContainsKey('exit')) { [int]$answer['exit'] } else { $exitFor[$o] })
    }
}
if ($answer['unsent']) { Save-State; exit 255 }
# The tool names a call by its own clock.
$id = "$([datetime]::UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'"))-$([guid]::NewGuid().ToString('N').Substring(0, 6))"

if ($verb -ceq 'status') {
    $code = $(if ($answer.ContainsKey('exit')) { [int]$answer['exit'] } elseif ($answer['failed']) { 1 } else { 0 })
    Save-State
    if ($answer.ContainsKey('lines')) { @($answer['lines']) | ForEach-Object { Write-Output $_ }; exit $code }
    $line = [ordered]@{ v = 1; id = $id; svc = $svc; pinned_digest = $null; running_digest = $null; running_sha = $null
        running_dirty = $null; health = $null; drift = $null; busy = $null; in_progress = $null; last = $null }
    if (-not $answer['failed']) {
        $busy = [bool]$state['busy']
        $line['pinned_digest'] = $s['pinned']
        $line['running_digest'] = $s['running']
        $line['running_sha'] = $s['sha']
        $line['health'] = $s['health']
        $line['drift'] = $(if ($s.ContainsKey('drift')) { $s['drift'] } else { -not ($s['pinned'] -and $s['pinned'] -ceq $s['running']) })
        $line['busy'] = $busy
        $line['in_progress'] = $(if ($busy) { $state['in_progress'] } else { $null })
        if ($s['last']) {
            $line['last'] = [ordered]@{}
            foreach ($k in @('id', 'verb', 'outcome', 'digest', 'sha', 'step', 'kind', 'at')) { $line['last'][$k] = $s['last'][$k] }
        }
        if ($answer['set']) { foreach ($k in $answer['set'].Keys) { $line[$k] = $answer['set'][$k] } }
    }
    Write-Output ('STACK-STATUS ' + ($line | ConvertTo-Json -Compress -Depth 4))
    exit $code
}

$prior = $s['pinned']
$outcome = $(if ($answer['outcome']) { $answer['outcome'] }
    elseif ($state['busy']) { 'busy' }
    elseif ($prior -cne $s['running']) { 'refused' }
    elseif ($prior -ceq $hex) { 'noop' } else { 'ok' })
$step = $answer['step']; $kind = $answer['kind']
if ($outcome -ceq 'busy') { $step = 'lock'; $kind = 'busy' }
elseif ($outcome -ceq 'refused' -and -not $kind) { $step = 'way_back'; $kind = 'drift' }

if ($answer['killed']) {
    # SIGKILL, OOM or a reboot between `compose up` and the rename.
    $s['running'] = $hex; $s['sha'] = $sha
    Save-State
    exit 255
}
if ($answer['superseded_by']) { $s['running'] = $answer['superseded_by']; $s['sha'] = ('e' * 40) }
if ($verb -ceq 'deploy' -and ($outcome -in @('ok', 'noop') -or $answer['apply'])) {
    $s['pinned'] = $hex; $s['running'] = $hex; $s['sha'] = $sha
}
if ($outcome -cne 'busy') {
    $s['last'] = [ordered]@{ id = $id; verb = $verb; outcome = $outcome; digest = $hex; sha = $sha; step = $step; kind = $kind; at = $now }
}
if ($answer['then_runs']) { $s['running'] = $answer['then_runs']; $s['sha'] = ('e' * 40) }
Save-State
if ($answer['drop']) { exit 255 }
$code = $(if ($answer.ContainsKey('exit')) { [int]$answer['exit'] } else { $exitFor[$outcome] })
if ($answer.ContainsKey('lines')) { @($answer['lines']) | ForEach-Object { Write-Output $_ }; exit $code }
Write-Output ('DEPLOY-RESULT ' + ([ordered]@{ v = 1; id = $id; outcome = $outcome; svc = $svc; digest = $hex; sha = $sha
            prior_digest = $prior; step = $step; kind = $kind; migrations_applied = 0; dump = $null
            timings = [ordered]@{ pull_s = $null; premigrate_s = $null; swap_s = $null; healthy_s = $null; watch_s = $null } } | ConvertTo-Json -Compress))
exit $code
