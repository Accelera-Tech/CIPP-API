# Pester tests for Invoke-ExecAcceleraEntraAppAccess (accelera-platform #6589).
# Pins: one allow-listed write per call, identifiers validated before they reach Graph,
# delegated (GDAP) token only, and no tenant-wide grant without TenantWide = true.

BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $FunctionPath = Get-ChildItem -Path (Join-Path $RepoRoot 'Modules') -Recurse -Filter 'Invoke-ExecAcceleraEntraAppAccess.ps1' -File -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
    if (-not $FunctionPath) { throw 'Could not locate Invoke-ExecAcceleraEntraAppAccess.ps1 under Modules/' }

    $Accelerators = [PSObject].Assembly.GetType('System.Management.Automation.TypeAccelerators')
    if (-not ('HttpStatusCode' -as [type])) { $Accelerators::Add('HttpStatusCode', [System.Net.HttpStatusCode]) }

    class HttpResponseContext {
        [int]$StatusCode
        [object]$Body
    }
    function Get-CippException { param($Exception) @{ NormalizedError = "$Exception" } }
    function Write-LogMessage { param($headers, $API, $tenant, $message, $Sev, $LogData) }
    function New-GraphPOSTRequest { param($uri, $tenantid, $body, $type, $AsApp, $maxRetries) }

    . $FunctionPath

    $script:SP = '11111111-2222-3333-4444-555555555555'
    $script:User = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
    $script:Graph = 'f1d8b3d7-f99d-42d5-ab21-9222c69f0da2'

    function New-Req([hashtable]$Body) {
        $Merged = @{ tenantFilter = 'contoso.com' }
        foreach ($Key in $Body.Keys) { $Merged[$Key] = $Body[$Key] }
        [pscustomobject]@{ Params = @{ CIPPEndpoint = 'ExecAcceleraEntraAppAccess' }; Headers = @{}; Body = [pscustomobject]$Merged }
    }
}

Describe 'Invoke-ExecAcceleraEntraAppAccess' {
    BeforeEach {
        $script:Call = $null
        Mock -CommandName New-GraphPOSTRequest -MockWith {
            $script:Call = @{ uri = $uri; tenantid = $tenantid; body = $body; type = $type; AsApp = $AsApp; maxRetries = $maxRetries }
            [pscustomobject]@{ id = 'new-object-id'; appId = 'a'; displayName = 'X' }
        }
    }

    It 'creates a service principal on v1.0 with the delegated token' {
        $r = Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'CreateServicePrincipal'; AppId = 'e0476654-c1d5-430b-ab80-70cbd947616a' })
        $r.StatusCode | Should -Be 200
        $script:Call.uri | Should -Be 'https://graph.microsoft.com/v1.0/servicePrincipals'
        $script:Call.type | Should -Be 'POST'
        $script:Call.AsApp | Should -BeNullOrEmpty
        $script:Call.maxRetries | Should -Be 1
        ($script:Call.body | ConvertFrom-Json).appId | Should -Be 'e0476654-c1d5-430b-ab80-70cbd947616a'
        $r.Body.Results.created.id | Should -Be 'new-object-id'
    }

    It 'refuses an unknown action and a case-variant action' {
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'Delete' })).StatusCode | Should -Be 400
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'createservicePrincipal'; AppId = $script:SP })).StatusCode | Should -Be 400
        Should -Invoke New-GraphPOSTRequest -Times 0 -Exactly
    }

    It 'refuses AllTenants and a missing tenant' {
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ tenantFilter = 'AllTenants'; Action = 'CreateServicePrincipal'; AppId = $script:SP })).StatusCode | Should -Be 400
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ tenantFilter = ''; Action = 'CreateServicePrincipal'; AppId = $script:SP })).StatusCode | Should -Be 400
        Should -Invoke New-GraphPOSTRequest -Times 0 -Exactly
    }

    It 'refuses a non-GUID id that would otherwise reach the URL' {
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'SetAssignmentRequired'; ServicePrincipalId = "$($script:SP)/owners"; Value = $true })).StatusCode | Should -Be 400
        Should -Invoke New-GraphPOSTRequest -Times 0 -Exactly
    }

    It 'requires a real boolean for SetAssignmentRequired' {
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'SetAssignmentRequired'; ServicePrincipalId = $script:SP; Value = 'true' })).StatusCode | Should -Be 400
        $r = Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'SetAssignmentRequired'; ServicePrincipalId = $script:SP; Value = $true })
        $r.StatusCode | Should -Be 200
        $script:Call.type | Should -Be 'PATCH'
        ($script:Call.body | ConvertFrom-Json).appRoleAssignmentRequired | Should -BeTrue
    }

    It 'assigns a user with the default access role' {
        Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'AssignUser'; ServicePrincipalId = $script:SP; UserId = $script:User }) | Out-Null
        $script:Call.uri | Should -Be "https://graph.microsoft.com/v1.0/servicePrincipals/$($script:SP)/appRoleAssignedTo"
        $b = $script:Call.body | ConvertFrom-Json
        $b.principalId | Should -Be $script:User
        $b.resourceId | Should -Be $script:SP
        $b.appRoleId | Should -Be '00000000-0000-0000-0000-000000000000'
    }

    It 'creates a Principal grant with the exact scope string' {
        Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'CreateGrant'; ClientId = $script:SP; ResourceId = $script:Graph; PrincipalId = $script:User; ConsentType = 'Principal'; Scope = 'openid profile offline_access User.Read Mail.Read' }) | Out-Null
        $b = $script:Call.body | ConvertFrom-Json
        $b.consentType | Should -Be 'Principal'
        $b.principalId | Should -Be $script:User
        $b.scope | Should -Be 'openid profile offline_access User.Read Mail.Read'
    }

    It 'refuses an AllPrincipals grant without TenantWide' {
        $r = Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'CreateGrant'; ClientId = $script:SP; ResourceId = $script:Graph; ConsentType = 'AllPrincipals'; Scope = 'User.Read' })
        $r.StatusCode | Should -Be 400
        Should -Invoke New-GraphPOSTRequest -Times 0 -Exactly
    }

    It 'refuses a Principal grant without a PrincipalId and an unknown consent type' {
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'CreateGrant'; ClientId = $script:SP; ResourceId = $script:Graph; ConsentType = 'Principal'; Scope = 'User.Read' })).StatusCode | Should -Be 400
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'CreateGrant'; ClientId = $script:SP; ResourceId = $script:Graph; PrincipalId = $script:User; ConsentType = 'principal'; Scope = 'User.Read' })).StatusCode | Should -Be 400
        Should -Invoke New-GraphPOSTRequest -Times 0 -Exactly
    }

    It 'refuses a scope string carrying anything but permission names' {
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'CreateGrant'; ClientId = $script:SP; ResourceId = $script:Graph; PrincipalId = $script:User; ConsentType = 'Principal'; Scope = 'User.Read,Mail.Send' })).StatusCode | Should -Be 400
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'UpdateGrant'; GrantId = 'ERERESIiMzNERFVVVVVVVdez2PGd-dVCqyGSIsafDaKqqqqqu7vMzN3d7u7u7u7u'; Scope = 'User.Read"}' })).StatusCode | Should -Be 400
        Should -Invoke New-GraphPOSTRequest -Times 0 -Exactly
    }

    It 'deletes a grant by its opaque id and refuses a path in the id' {
        Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'DeleteGrant'; GrantId = 'ERERESIiMzNERFVVVVVVVdez2PGd-dVCqyGSIsafDaKqqqqqu7vMzN3d7u7u7u7u' }) | Out-Null
        $script:Call.type | Should -Be 'DELETE'
        $script:Call.uri | Should -Be 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants/ERERESIiMzNERFVVVVVVVdez2PGd-dVCqyGSIsafDaKqqqqqu7vMzN3d7u7u7u7u'
        (Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'DeleteGrant'; GrantId = '../servicePrincipals/abc' })).StatusCode | Should -Be 400
    }

    It 'reports a Graph failure as an error, not success' {
        Mock -CommandName New-GraphPOSTRequest -MockWith { throw 'Insufficient privileges to complete the operation.' }
        $r = Invoke-ExecAcceleraEntraAppAccess -Request (New-Req @{ Action = 'CreateServicePrincipal'; AppId = 'e0476654-c1d5-430b-ab80-70cbd947616a' })
        $r.StatusCode | Should -Be 500
        $r.Body.Results.state | Should -Be 'error'
        $r.Body.Results.resultText | Should -Match 'Insufficient privileges'
    }
}
