package systemtun

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Exercise the embedded script without modifying system policy, even on Windows.
func TestNRPTScript(t *testing.T) {
	shell, err := exec.LookPath("pwsh")
	if err != nil {
		shell, err = exec.LookPath("powershell.exe")
	}
	if err != nil {
		t.Skip("PowerShell not installed")
	}
	script, err := os.ReadFile("nrpt.ps1")
	if err != nil {
		t.Fatal(err)
	}
	const mock = `
$localRules = @(
    [pscustomobject]@{Name='unrelated'; DisplayName='other'; Namespace=@('existing.test')},
    [pscustomobject]@{Name='dead'; DisplayName='UnEasyConnect-Hosts-1999999999-1'; Namespace=@('old.test')},
    [pscustomobject]@{Name='live'; DisplayName='UnEasyConnect-Hosts-LIVEPID-1'; Namespace=@('live.test')}
)
$global:added = @()
function Get-DnsClientNrptRule { $localRules }
function Get-DnsClientNrptPolicy([switch]$Effective) {
    if (!$Effective) {throw 'expected effective policy'}
    if ($env:UE_MOCK -ne 'blocked') { $global:added }
}
function Add-DnsClientNrptRule($Namespace,$NameServers,$DisplayName,$Comment) {
    if ($NameServers -ne '127.0.0.53' -or !$Comment -or $Namespace.StartsWith('.')) {throw 'bad mapping'}
    $global:added += [pscustomobject]@{Namespace=@($Namespace);NameServers=@($NameServers)}
    Write-Output "added $Namespace"
}
function Remove-DnsClientNrptRule {
    param([Parameter(ValueFromPipeline)]$Rule,[string]$Name,[switch]$Force)
    process { if ($Rule) { $Name = $Rule.Name }; Write-Output "removed $Name" }
}
function Start-Sleep($Milliseconds) {}
`
	for _, tc := range []struct {
		action, mode, domain, want string
		fail                       bool
	}{
		{"install", "", "app.test", "added app.test", false},
		{"install", "", "existing.test", "Conflicting NRPT", true},
		{"install", "blocked", "app.test", "NRPT rule not effective", true},
		{"recover", "", "", "removed dead", false},
		{"remove", "", "", "removed live", false},
	} {
		t.Run(tc.action+tc.mode+tc.domain, func(t *testing.T) {
			data, _ := json.Marshal(map[string]any{"Action": tc.action, "Marker": fmt.Sprintf("UnEasyConnect-Hosts-%d-1", os.Getpid()), "Server": "127.0.0.53", "Domains": []string{tc.domain}})
			cmd := exec.Command(shell, "-NoProfile", "-NonInteractive", "-Command", strings.ReplaceAll(mock, "LIVEPID", fmt.Sprint(os.Getpid()))+string(script))
			cmd.Env = append(os.Environ(), "UE_MOCK="+tc.mode, "POWERSHELL_TELEMETRY_OPTOUT=1")
			cmd.Stdin = strings.NewReader(string(data))
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fail || !strings.Contains(string(out), tc.want) || (!tc.fail && strings.TrimSpace(string(out)) != tc.want) {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}
