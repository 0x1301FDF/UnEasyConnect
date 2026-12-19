$ErrorActionPreference = 'Stop'
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$rules = @(Get-DnsClientNrptRule)
if ($request.Action -eq 'remove') {
    $rules | Where-Object { $_.DisplayName -eq $request.Marker } | Remove-DnsClientNrptRule -Force
    return
}
if ($request.Action -eq 'recover') {
    foreach ($rule in $rules) {
        if ($rule.DisplayName -match '^UnEasyConnect-Hosts-([0-9]+)-[0-9]+$') {
            $owner = Get-Process -Id ([int]$Matches[1]) -ErrorAction SilentlyContinue
            if (!$owner -or ($rule.Comment -and $owner.StartTime -and $rule.Comment -ne $owner.StartTime.ToUniversalTime().Ticks.ToString())) {
                Remove-DnsClientNrptRule -Name $rule.Name -Force
            }
        }
    }
    return
}
if ($request.Action -ne 'install') { throw 'Invalid mapping operation' }
$ownerId = [int]($request.Marker.Split('-')[2])
$stamp = (Get-Process -Id $ownerId).StartTime.ToUniversalTime().Ticks.ToString()
$existing = @{}
foreach ($rule in @(Get-DnsClientNrptPolicy -Effective) + $rules) {
    foreach ($domain in $rule.Namespace) { $existing[$domain] = $true }
}
foreach ($domain in $request.Domains) {
    if ($existing.ContainsKey($domain)) { throw "Conflicting NRPT rule for $domain" }
}
foreach ($domain in $request.Domains) {
    Add-DnsClientNrptRule -Namespace $domain -NameServers $request.Server -DisplayName $request.Marker -Comment $stamp
}
# A domain group policy can suppress local rules even when creation succeeds.
for ($attempt = 0; $attempt -lt 10; $attempt++) {
    $effective = @{}
    foreach ($rule in Get-DnsClientNrptPolicy -Effective) {
        foreach ($domain in $rule.Namespace) { $effective[$domain] = $rule.NameServers -join ',' }
    }
    $missing = @($request.Domains | Where-Object { $effective[$_] -ne $request.Server })
    if (!$missing.Count) { return }
    Start-Sleep -Milliseconds 200
}
throw "NRPT rule not effective for $($missing[0]); check group policy or other VPN rules"
