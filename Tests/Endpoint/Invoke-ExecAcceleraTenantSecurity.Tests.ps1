# Pins: one allow-listed write per call, strict types, one named tenant, and every action reversible.
BeforeAll {
    $RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $FunctionPath = Get-ChildItem -Path (Join-Path $RepoRoot 'Modules') -Recurse -Filter 'Invoke-ExecAcceleraTenantSecurity.ps1' -File | Select-Object -First 1 -ExpandProperty FullName
    $Accelerators = [PSObject].Assembly.GetType('System.Management.Automation.TypeAccelerators')
    if (-not ('HttpStatusCode' -as [type])) { $Accelerators::Add('HttpStatusCode', [System.Net.HttpStatusCode]) }
    class HttpResponseContext { [int]$StatusCode; [object]$Body }
    function Get-CippException { param($Exception) @{ NormalizedError = "$Exception" } }
    function Write-LogMessage { param($headers, $API, $tenant, $message, $Sev, $LogData) }
    function New-GraphPOSTRequest { param($uri, $tenantid, $body, $type, $AsApp, $maxRetries) }
    function New-ExoRequest { param($tenantid, $cmdlet, $cmdParams, $useSystemMailbox) }
    . $FunctionPath
    # Round-trip through JSON so types match what the Functions host delivers.
    function Send([hashtable]$B) {
        if (-not $B.ContainsKey('tenantFilter')) { $B.tenantFilter = 'contoso.com' }
        Invoke-ExecAcceleraTenantSecurity -Request ([pscustomobject]@{ Params = @{ CIPPEndpoint = 'x' }; Headers = @{}; Body = ($B | ConvertTo-Json -Depth 8 | ConvertFrom-Json) })
    }
}
Describe 'Invoke-ExecAcceleraTenantSecurity' {
    BeforeEach {
        $script:Exo = [System.Collections.Generic.List[object]]::new(); $script:G = $null
        $script:Assign = @([pscustomobject]@{ Role = 'My Custom Apps'; RoleAssigneeName = 'Default Role Assignment Policy'; RoleAssigneeType = 'RoleAssignmentPolicy'; Guid = 'g-1' })
        Mock New-ExoRequest { $script:Exo.Add(@{ cmdlet = $cmdlet; p = $cmdParams; t = $tenantid }); if ($cmdlet -like 'Get-*') { $script:Assign } }
        Mock New-GraphPOSTRequest { $script:G = @{ uri = $uri; type = $type; body = ($body | ConvertFrom-Json); AsApp = $AsApp; maxRetries = $maxRetries } }
    }
    It 'sets the outbound policy with recipients as an array' {
        (Send @{ Action = 'SetOutboundSpamPolicy'; Identity = 'Default'; Settings = @{ AutoForwardingMode = 'Off'; ActionWhenThresholdReached = 'BlockUser'; NotifyOutboundSpam = $true; NotifyOutboundSpamRecipients = @('a@b.com') } }).StatusCode | Should -Be 200
        $script:Exo[0].cmdlet | Should -Be 'Set-HostedOutboundSpamFilterPolicy'
        $script:Exo[0].p.Identity | Should -Be 'Default'
        , $script:Exo[0].p.NotifyOutboundSpamRecipients | Should -BeOfType [array]
    }
    It 'can clear the outbound recipients (undo)' {
        (Send @{ Action = 'SetOutboundSpamPolicy'; Identity = 'Default'; Settings = @{ NotifyOutboundSpam = $false; NotifyOutboundSpamRecipients = @() } }).StatusCode | Should -Be 200
        @($script:Exo[0].p.NotifyOutboundSpamRecipients).Count | Should -Be 0
    }
    It 'refuses <Name>' -ForEach @(
        @{ Name = 'an unknown action'; B = @{ Action = 'Set-Mailbox'; Settings = @{ AuditEnabled = $true } } }
        @{ Name = 'a case-variant action'; B = @{ Action = 'setmailtips'; Settings = @{ MailTipsAllTipsEnabled = $true } } }
        @{ Name = 'AllTenants'; B = @{ tenantFilter = 'AllTenants'; Action = 'SetMailTips'; Settings = @{ MailTipsAllTipsEnabled = $true } } }
        @{ Name = 'a missing tenant'; B = @{ tenantFilter = ''; Action = 'SetMailTips'; Settings = @{ MailTipsAllTipsEnabled = $true } } }
        @{ Name = 'an unlisted setting'; B = @{ Action = 'SetMailboxAudit'; Identity = 'x@y.com'; Settings = @{ ForwardingSmtpAddress = 'e@evil.com' } } }
        @{ Name = 'a string boolean'; B = @{ Action = 'SetMailboxAudit'; Identity = 'x@y.com'; Settings = @{ AuditEnabled = 'true' } } }
        @{ Name = 'a missing identity'; B = @{ Action = 'SetMailboxAudit'; Settings = @{ AuditEnabled = $true } } }
        @{ Name = 'a wildcard identity'; B = @{ Action = 'SetSharingPolicy'; Identity = '*'; Settings = @{ Enabled = $false } } }
        @{ Name = 'retention over 30'; B = @{ Action = 'SetContentFilterPolicy'; Identity = 'Default'; Settings = @{ QuarantineRetentionPeriod = 31 } } }
        @{ Name = 'an INKY-breaking setting'; B = @{ Action = 'SetContentFilterPolicy'; Identity = 'Default'; Settings = @{ SpamAction = 'Quarantine' } } }
        @{ Name = 'a bad recipient'; B = @{ Action = 'SetOutboundSpamPolicy'; Identity = 'Default'; Settings = @{ NotifyOutboundSpamRecipients = @('a@b.com', 'nope') } } }
        @{ Name = 'another role'; B = @{ Action = 'AddAddinRoleAssignment'; Settings = @{ Role = 'Organization Management'; Policy = 'Default Role Assignment Policy' } } }
        @{ Name = 'an unlisted consent policy'; B = @{ Action = 'SetUserConsentPolicies'; Settings = @{ PolicyIds = @('ManagePermissionGrantsForSelf.custom') } } }
        @{ Name = 'consent workflow with no reviewer'; B = @{ Action = 'SetAdminConsentRequest'; Settings = @{ IsEnabled = $true; NotifyReviewers = $true; RemindersEnabled = $true; RequestDurationInDays = 30 } } }
        @{ Name = 'a warning after the sign-out'; B = @{ Action = 'SetSharePointSessionAndAuth'; Settings = @{ IdleSignOut = @{ Enabled = $true; WarnAfterSeconds = 3600; SignOutAfterSeconds = 3300 } } } }
        @{ Name = 'SharePoint sharing changes'; B = @{ Action = 'SetSharePointSessionAndAuth'; Settings = @{ sharingCapability = 'disabled' } } }
        @{ Name = 'a replaced protected-user list'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ TargetedUsersToProtect = @('Pat Example;pat@contoso.com') } } }
        @{ Name = 'a list edit with another key'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ ExcludedSenders = @{ Replace = @('a@b.com') } } } }
        @{ Name = 'an empty list edit'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ ExcludedSenders = @{ Add = @() } } } }
        @{ Name = 'a wildcard excluded sender'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ ExcludedSenders = @{ Add = @('*@contoso.com') } } } }
        @{ Name = 'a domain as an excluded sender'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ ExcludedSenders = @{ Add = @('contoso.com') } } } }
        @{ Name = 'a wildcard excluded domain'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ ExcludedDomains = @{ Add = @('*.contoso.com') } } } }
        @{ Name = 'a protected user with no address'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ TargetedUsersToProtect = @{ Add = @('Pat Example') } } } }
        @{ Name = 'an unknown impersonation action'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ TargetedUserProtectionAction = 'quarantine' } } }
        @{ Name = 'a threshold above 4'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ PhishThresholdLevel = 5 } } }
        @{ Name = 'a spoof setting'; B = @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Policy'; Settings = @{ EnableSpoofIntelligence = $false } } }
        @{ Name = 'an anti-phish change with no policy'; B = @{ Action = 'SetAntiPhishPolicy'; Settings = @{ PhishThresholdLevel = 2 } } }
        @{ Name = 'empty settings'; B = @{ Action = 'SetMailTips'; Settings = @{} } }
    ) {
        (Send $B).StatusCode | Should -Be 400
        Should -Invoke New-ExoRequest -Times 0 -Exactly
        Should -Invoke New-GraphPOSTRequest -Times 0 -Exactly
    }
    It 'removes one exact add-in role assignment by GUID' {
        (Send @{ Action = 'RemoveAddinRoleAssignment'; Settings = @{ Role = 'My Custom Apps'; Policy = 'Default Role Assignment Policy' } }).StatusCode | Should -Be 200
        $script:Exo[1].cmdlet | Should -Be 'Remove-ManagementRoleAssignment'
        $script:Exo[1].p.Identity | Should -Be 'g-1'
    }
    It 'removes nothing when the assignment is ambiguous or absent' {
        $script:Assign = @()
        (Send @{ Action = 'RemoveAddinRoleAssignment'; Settings = @{ Role = 'My Custom Apps'; Policy = 'Default Role Assignment Policy' } }).StatusCode | Should -Be 400
        $script:Exo.Count | Should -Be 1
    }
    It 'sets only the consent policy list' {
        $ids = @('ManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team', 'ManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-chat')
        (Send @{ Action = 'SetUserConsentPolicies'; Settings = @{ PolicyIds = $ids } }).StatusCode | Should -Be 200
        $script:G.type | Should -Be 'PATCH'; $script:G.AsApp | Should -BeNullOrEmpty; $script:G.maxRetries | Should -Be 1
        @($script:G.body.PSObject.Properties.Name) | Should -Be @('defaultUserRolePermissions')
        $script:G.body.defaultUserRolePermissions.permissionGrantPoliciesAssigned | Should -Be $ids
    }
    It 'turns the consent workflow on, and back to its original off state' {
        $u = '11111111-2222-3333-4444-555555555555'
        (Send @{ Action = 'SetAdminConsentRequest'; Settings = @{ IsEnabled = $true; NotifyReviewers = $true; RemindersEnabled = $true; RequestDurationInDays = 30; ReviewerUserIds = @($u) } }).StatusCode | Should -Be 200
        $script:G.body.reviewers[0].query | Should -Be "/users/$u"
        (Send @{ Action = 'SetAdminConsentRequest'; Settings = @{ IsEnabled = $false; NotifyReviewers = $false; RemindersEnabled = $false; RequestDurationInDays = 0; ReviewerUserIds = @() } }).StatusCode | Should -Be 200
        $script:G.body.isEnabled | Should -BeFalse
    }
    It 'sets SharePoint idle sign-out and legacy auth only' {
        (Send @{ Action = 'SetSharePointSessionAndAuth'; Settings = @{ LegacyAuthEnabled = $false; IdleSignOut = @{ Enabled = $true; WarnAfterSeconds = 3300; SignOutAfterSeconds = 3600 } } }).StatusCode | Should -Be 200
        $script:G.body.isLegacyAuthProtocolsEnabled | Should -BeFalse
        $script:G.body.idleSessionSignOut.warnAfterInSeconds | Should -Be 3300
        $script:G.body.idleSessionSignOut.signOutAfterInSeconds | Should -Be 3600
    }
    It 'sends one anti-phish change with lists as add/remove edits, never as a replacement' {
        (Send @{ Action = 'SetAntiPhishPolicy'; Identity = 'Exec Anit Phishing Policy'; Settings = @{
                    EnableTargetedUserProtection = $true; TargetedUserProtectionAction = 'Quarantine'; PhishThresholdLevel = 2
                    TargetedUsersToProtect = @{ Add = @('Pat Example;pat@contoso.com') }
                    ExcludedSenders = @{ Remove = @('old@contoso.com') }
                } }).StatusCode | Should -Be 200
        $script:Exo.Count | Should -Be 1
        $script:Exo[0].cmdlet | Should -Be 'Set-AntiPhishPolicy'
        $p = $script:Exo[0].p
        $p.Identity | Should -Be 'Exec Anit Phishing Policy'
        $p.EnableTargetedUserProtection | Should -BeTrue
        $p.PhishThresholdLevel | Should -Be 2
        $p.TargetedUsersToProtect['@odata.type'] | Should -Be '#Exchange.GenericHashTable'
        , $p.TargetedUsersToProtect.Add | Should -BeOfType [array]
        $p.TargetedUsersToProtect.Add | Should -Be 'Pat Example;pat@contoso.com'
        $p.TargetedUsersToProtect.ContainsKey('Remove') | Should -BeFalse
        $p.ExcludedSenders.Remove | Should -Be 'old@contoso.com'
        $p.ExcludedSenders.ContainsKey('Add') | Should -BeFalse
        $p.ContainsKey('ExcludedDomains') | Should -BeFalse
    }
    It 'reports an Exchange failure as an error' {
        Mock New-ExoRequest { throw 'denied' }
        $r = Send @{ Action = 'SetMailTips'; Settings = @{ MailTipsExternalRecipientsTipsEnabled = $true } }
        $r.StatusCode | Should -Be 500; $r.Body.Results.state | Should -Be 'error'
    }
}
