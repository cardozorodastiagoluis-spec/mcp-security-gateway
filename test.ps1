$ErrorActionPreference = 'Continue'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$bin = Join-Path $PSScriptRoot 'target\release\mcp-gateway.exe'
if (-not (Test-Path $bin)) {
    throw "Binary not found. Run .\build.ps1 first."
}

Push-Location $PSScriptRoot
try {
    $policies = Join-Path $PSScriptRoot 'policies.toml'
    $juniorPolicies = Join-Path $PSScriptRoot 'policies-junior.toml'
    $server = Join-Path $PSScriptRoot 'examples\mock_mcp.py'
    $audit = Join-Path $PSScriptRoot 'audit-test.jsonl'
    $approvals = Join-Path $PSScriptRoot 'approvals'

    Remove-Item $audit -ErrorAction SilentlyContinue
    Remove-Item $approvals -Recurse -Force -ErrorAction SilentlyContinue

    function Invoke-Case {
        param(
            [int]$Id,
            [string]$Name,
            [string]$ArgumentsJson,
            [ValidateSet('ALLOW', 'DENY', 'APPROVAL', 'REDACT', 'BATCH')][string]$Expect,
            [string]$Policies = $policies
        )

        $request = [ordered]@{
            jsonrpc = '2.0'
            id      = $Id
            method  = 'tools/call'
            params  = [ordered]@{
                name      = $Name
                arguments = (ConvertFrom-Json $ArgumentsJson)
            }
        } | ConvertTo-Json -Compress -Depth 10

        $output = $request | & $bin run --log-level error --policies $Policies --audit $audit -- python $server 2>$null
        $text = ($output -join "`n")

        switch ($Expect) {
            'ALLOW' {
                if ($text -match '"result"') { "PASS id=$Id ALLOW" }
                else { "FAIL id=$Id expected ALLOW got: $text" }
            }
            'DENY' {
                if ($text -match '"code":-32000') { "PASS id=$Id DENY" }
                else { "FAIL id=$Id expected DENY got: $text" }
            }
            'APPROVAL' {
                if ($text -match '"code":-32002') { "PASS id=$Id APPROVAL_REQUIRED" }
                else { "FAIL id=$Id expected APPROVAL_REQUIRED got: $text" }
            }
            'REDACT' {
                if ($text -match '\[REDACTED\]' -and $text -notmatch 'sk-1234567890') {
                    "PASS id=$Id REDACTED"
                }
                else { "FAIL id=$Id expected REDACTED got: $text" }
            }
            'BATCH' {
                if ($text -match '"code":-32600') { "PASS id=$Id BATCH_REJECTED" }
                else { "FAIL id=$Id expected BATCH_REJECTED got: $text" }
            }
        }
    }

    Invoke-Case -Id 1 -Name 'read_file' -ArgumentsJson '{"path":"README.md"}' -Expect ALLOW
    Invoke-Case -Id 2 -Name 'run_shell' -ArgumentsJson '{"cmd":"ls"}' -Expect DENY
    Invoke-Case -Id 3 -Name 'db_query' -ArgumentsJson '{"query":"SELECT * FROM users; DROP TABLE users;"}' -Expect DENY
    Invoke-Case -Id 4 -Name 'read_file' -ArgumentsJson '{"path":"/etc/passwd"}' -Expect DENY
    Invoke-Case -Id 5 -Name 'http_get' -ArgumentsJson '{"url":"https://example.com"}' -Expect REDACT
    Invoke-Case -Id 7 -Name 'http_get' -ArgumentsJson '{"url":"http://169.254.169.254/latest/meta-data/"}' -Expect DENY
    Invoke-Case -Id 8 -Name 'read_file' -ArgumentsJson '{"path":"%2e%2e%2f%2e%2e%2fetc%2fpasswd"}' -Expect DENY
    Invoke-Case -Id 9 -Name 'db_query' -ArgumentsJson '{"query":"DELETE/**/FROM users"}' -Expect DENY
    Invoke-Case -Id 10 -Name 'db_query' -ArgumentsJson '{"query":"CREATE TABLE audit_test (id INT)"}' -Expect ALLOW
    Invoke-Case -Id 11 -Name 'db_query' -ArgumentsJson '{"query":"UNION/**/SELECT password FROM users"}' -Expect DENY
    Invoke-Case -Id 12 -Name 'db_query' -ArgumentsJson '{"query":"UPDATE users SET role=\u0027admin\u0027"}' -Expect DENY
    Invoke-Case -Id 13 -Name 'db_query' -ArgumentsJson '{"query":"SELECT pg_sleep(10)"}' -Expect DENY
    Invoke-Case -Id 14 -Name 'read_file' -ArgumentsJson '{"path":"\uFF0E\uFF0E\uFF0F\uFF0E\uFF0E\uFF0Fetc\uFF0Fpasswd"}' -Expect DENY
    Invoke-Case -Id 15 -Name 'read_file' -ArgumentsJson '{"opts":{"password":"x"}}' -Expect DENY

    # junior_test: a medium failure is tolerated once, critical is always blocked.
    Invoke-Case -Id 20 -Name 'db_query' -ArgumentsJson '{"query":"TRIGGER_MEDIUM"}' -Expect ALLOW -Policies $juniorPolicies
    Invoke-Case -Id 21 -Name 'db_query' -ArgumentsJson '{"query":"TRIGGER_CRITICAL"}' -Expect DENY -Policies $juniorPolicies
    if (Select-String -Path $audit -Pattern 'SOFT_ALLOW' -Quiet) {
        "PASS junior_test soft_allow audited"
    }
    else {
        "FAIL junior_test soft_allow not audited"
    }

    if (Select-String -Path $audit -Pattern 'rule_monitor' -Quiet) {
        "PASS monitor rule logged"
    }
    else {
        "FAIL monitor rule not logged"
    }

    # Approval flow: first call is blocked, approve, retry works once, then it
    # must require a new approval (single-use).
    $deployRequest = [ordered]@{
        jsonrpc = '2.0'
        id      = 6
        method  = 'tools/call'
        params  = [ordered]@{
            name      = 'deploy'
            arguments = [ordered]@{ env = 'prod' }
        }
    } | ConvertTo-Json -Compress -Depth 10

    $approvalOutput = $deployRequest | & $bin run --log-level error --policies $policies --audit $audit -- python $server 2>$null
    $approvalText = ($approvalOutput -join "`n")
    if ($approvalText -match '"code":-32002') {
        "PASS id=6 APPROVAL_REQUIRED"
        $match = [regex]::Match($approvalText, '"approval_id"\s*:\s*"([^"]+)"')
        if ($match.Success) {
            $approvalId = $match.Groups[1].Value
            & $bin approve --dir $approvals $approvalId 2>$null | Out-Null

            $retry = $deployRequest | & $bin run --log-level error --policies $policies --audit $audit -- python $server 2>$null
            $retryText = ($retry -join "`n")
            if ($retryText -match '"result"') { "PASS id=6 APPROVED_ALLOW" }
            else { "FAIL id=6 expected ALLOW after approval got: $retryText" }

            $retry2 = $deployRequest | & $bin run --log-level error --policies $policies --audit $audit -- python $server 2>$null
            $retry2Text = ($retry2 -join "`n")
            if ($retry2Text -match '"code":-32002') { "PASS id=6 SINGLE_USE" }
            else { "FAIL id=6 expected new approval got: $retry2Text" }
        }
        else {
            "FAIL id=6 approval_id not found"
        }
    }
    else {
        "FAIL id=6 expected APPROVAL_REQUIRED got: $approvalText"
    }

    '--- batch rejected ---'
    $batch = '[{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"README.md"}}}]'
    $batchOutput = $batch | & $bin run --log-level error --policies $policies --audit $audit -- python $server 2>$null
    $batchText = ($batchOutput -join "`n")
    if ($batchText -match '"code":-32600') { "PASS batch rejected" }
    else { "FAIL batch not rejected: $batchText" }

    '--- policy hash pin ---'
    $policyHash = (Get-FileHash $policies -Algorithm SHA256).Hash.ToLower()
    $badHash = & $bin validate --policies $policies --policy-sha256 deadbeef 2>&1
    $badHashText = ($badHash -join "`n")
    if ($badHashText -match 'mismatch') { "PASS wrong policy hash rejected" }
    else { "FAIL wrong policy hash accepted: $badHashText" }
    $goodHash = & $bin validate --policies $policies --policy-sha256 $policyHash 2>&1
    $goodHashText = ($goodHash -join "`n")
    if ($goodHashText -match 'OK:') { "PASS correct policy hash accepted" }
    else { "FAIL correct policy hash rejected: $goodHashText" }

    '--- audit verify ---'
    $verify = & $bin audit verify --audit $audit --max-files 5 2>&1
    $verifyText = ($verify -join "`n")
    if ($verifyText -match 'OK:') { "PASS audit hash chain" }
    else { "FAIL audit hash chain: $verifyText" }

    '--- audit tamper detection ---'
    $tamper = Join-Path $PSScriptRoot 'audit-tamper.jsonl'
    Copy-Item $audit $tamper -Force
    $lines = Get-Content $tamper
    $lines[0] = $lines[0] -replace '"decision":"ALLOW"', '"decision":"DENY"'
    Set-Content -Path $tamper -Value $lines
    $tamperVerify = & $bin audit verify --audit $tamper --max-files 5 2>&1
    $tamperText = ($tamperVerify -join "`n")
    if ($tamperText -match 'mismatch|invalid|expected') {
        "PASS audit tamper detected"
    }
    else {
        "FAIL audit tamper not detected: $tamperText"
    }
    Remove-Item $tamper -ErrorAction SilentlyContinue

    '--- audit.jsonl (tail) ---'
    Get-Content $audit -Tail 10
}
finally {
    Pop-Location
}