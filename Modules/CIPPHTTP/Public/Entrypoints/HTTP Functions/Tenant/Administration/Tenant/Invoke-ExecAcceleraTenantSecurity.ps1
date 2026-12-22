function Invoke-ExecAcceleraTenantSecurity {
    <#
    .FUNCTIONALITY
        Entrypoint
    .ROLE
        Tenant.Administration.ReadWrite
    .DESCRIPTION
        Accelera fork. Narrow, allow-listed writes for Microsoft 365 security settings in ONE GDAP client tenant.
        Each call performs exactly one named action with a fixed cmdlet or Graph URL and a fixed set of typed settings;
        an unknown action, setting, type or value is refused before anything is sent. Every action can also write the
        previous value back, so a change can be undone through the same endpoint. The caller owns authorisation,
        the before-snapshot and the read-back.
    #>
    [CmdletBinding()]
    param($Request, $TriggerMetadata)

    $APIName = $Request.Params.CIPPEndpoint
    $Headers = $Request.Headers
    $Body = $Request.Body

    function Out-Reject([string]$Message) {
        return ([HttpResponseContext]@{
                StatusCode = [HttpStatusCode]::BadRequest
                Body       = @{ Results = @{ state = 'error'; resultText = $Message } }
            })
    }

    $IsBool = { param($v) $v -is [bool] }
    $IsEmail = { param($v) $v -is [string] -and $v -match '^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$' }
    function Test-IntRange($Value, [int]$Min, [int]$Max) {
        return (($Value -is [int] -or $Value -is [long]) -and $Value -ge $Min -and $Value -le $Max)
    }

    # Action -> cmdlet, whether it targets a named object, and the only settings it accepts.
    $ExoActions = @{
        SetOutboundSpamPolicy     = @{
            Cmdlet = 'Set-HostedOutboundSpamFilterPolicy'; Identity = $true
            Settings = @{
                AutoForwardingMode           = { param($v) $v -cin @('Automatic', 'Off', 'On') }
                ActionWhenThresholdReached   = { param($v) $v -cin @('BlockUser', 'BlockUserForToday', 'Alert') }
                NotifyOutboundSpam           = $IsBool
                NotifyOutboundSpamRecipients = { param($v) @($v).Count -le 10 -and @($v | Where-Object { -not (& $IsEmail $_) }).Count -eq 0 }
            }
        }
        SetContentFilterPolicy    = @{
            Cmdlet = 'Set-HostedContentFilterPolicy'; Identity = $true
            Settings = @{
                QuarantineRetentionPeriod = { param($v) Test-IntRange $v 1 30 }
                BulkThreshold             = { param($v) Test-IntRange $v 1 9 }
            }
        }
        SetSharingPolicy          = @{
            Cmdlet = 'Set-SharingPolicy'; Identity = $true
            Settings = @{ Enabled = $IsBool }
        }
        SetOwaMailboxPolicy       = @{
            Cmdlet = 'Set-OwaMailboxPolicy'; Identity = $true
            Settings = @{ AdditionalStorageProvidersAvailable = $IsBool }
        }
        SetMailTips               = @{
            Cmdlet = 'Set-OrganizationConfig'; Identity = $false
            Settings = @{
                MailTipsAllTipsEnabled                = $IsBool
                MailTipsExternalRecipientsTipsEnabled = $IsBool
                MailTipsGroupMetricsEnabled           = $IsBool
                MailTipsMailboxSourcedTipsEnabled     = $IsBool
                MailTipsLargeAudienceThreshold        = { param($v) Test-IntRange $v 1 1000 }
            }
        }
        SetMailboxAudit           = @{
            Cmdlet = 'Set-Mailbox'; Identity = $true
            Settings = @{ AuditEnabled = $IsBool }
        }
        RemoveAddinRoleAssignment = @{
            Cmdlet = 'Remove-ManagementRoleAssignment'; Identity = $false
            Settings = @{ Role = $null; Policy = $null }
        }
        AddAddinRoleAssignment    = @{
            Cmdlet = 'New-ManagementRoleAssignment'; Identity = $false
            Settings = @{ Role = $null; Policy = $null }
        }
    }
    $AddinRoles = @('My Custom Apps', 'My Marketplace Apps', 'My ReadWriteMailbox Apps')
    $GraphActions = @('SetUserConsentPolicies', 'SetAdminConsentRequest', 'SetSharePointSessionAndAuth')
    $IdentityPattern = '^[A-Za-z0-9][A-Za-z0-9 @._{}()&+-]{0,199}$'
    $GuidPattern = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'

    $TenantFilter = $Body.tenantFilter
    $Action = $Body.Action
    if ($TenantFilter -isnot [string] -or $TenantFilter -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{2,252}$' -or $TenantFilter -eq 'AllTenants') {
        return Out-Reject 'tenantFilter is required and must name exactly one tenant.'
    }
    $ValidActions = @($ExoActions.Keys) + $GraphActions
    if ($Action -isnot [string] -or $ValidActions -cnotcontains $Action) {
        return Out-Reject "Invalid Action. Valid actions: $(($ValidActions | Sort-Object) -join ', ')"
    }

    $Settings = @{}
    if ($Body.Settings -is [System.Collections.IDictionary]) {
        foreach ($Key in $Body.Settings.Keys) { $Settings[$Key] = $Body.Settings[$Key] }
    } elseif ($Body.Settings) {
        foreach ($Prop in $Body.Settings.PSObject.Properties) { $Settings[$Prop.Name] = $Prop.Value }
    }
    if ($Settings.Count -eq 0) { return Out-Reject 'Settings must name at least one setting.' }

    $ExoRequest = $null
    $GraphRequest = $null

    if ($ExoActions.ContainsKey($Action)) {
        $Spec = $ExoActions[$Action]
        foreach ($Key in $Settings.Keys) {
            if (@($Spec.Settings.Keys) -cnotcontains $Key) { return Out-Reject "$Action does not accept the setting '$Key'." }
            if ($Spec.Settings[$Key] -and -not (& $Spec.Settings[$Key] $Settings[$Key])) { return Out-Reject "$Key has a value this endpoint does not accept." }
        }
        $CmdParams = @{}
        if ($Action -in @('RemoveAddinRoleAssignment', 'AddAddinRoleAssignment')) {
            if ($AddinRoles -cnotcontains $Settings.Role) { return Out-Reject "Role must be one of: $($AddinRoles -join ', ')." }
            if ($Settings.Policy -isnot [string] -or $Settings.Policy -notmatch $IdentityPattern) { return Out-Reject 'Policy must name a role assignment policy.' }
            if ($Action -eq 'AddAddinRoleAssignment') {
                $CmdParams = @{ Role = $Settings.Role; Policy = $Settings.Policy }
            }
        } else {
            foreach ($Key in $Settings.Keys) { $CmdParams[$Key] = $Settings[$Key] }
            if ($CmdParams.ContainsKey('NotifyOutboundSpamRecipients')) { $CmdParams.NotifyOutboundSpamRecipients = @($Settings.NotifyOutboundSpamRecipients) }
        }
        if ($Spec.Identity) {
            if ($Body.Identity -isnot [string] -or $Body.Identity -notmatch $IdentityPattern) { return Out-Reject "$Action needs Identity, the exact name of the object to change." }
            $CmdParams.Identity = $Body.Identity
        }
        $ExoRequest = @{ tenantid = $TenantFilter; cmdlet = $Spec.Cmdlet; cmdParams = $CmdParams; useSystemMailbox = $true }
    } elseif ($Action -eq 'SetUserConsentPolicies') {
        $Allowed = @(
            'ManagePermissionGrantsForSelf.microsoft-user-default-legacy'
            'ManagePermissionGrantsForSelf.microsoft-user-default-low'
            'ManagePermissionGrantsForSelf.microsoft-user-default-recommended'
            'ManagePermissionGrantsForSelf.microsoft-user-default-allow-consent-apps'
            'ManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team'
            'ManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-chat'
        )
        if ($Settings.Count -ne 1 -or -not $Settings.ContainsKey('PolicyIds')) { return Out-Reject 'SetUserConsentPolicies takes only PolicyIds.' }
        $PolicyIds = @($Settings.PolicyIds)
        if (@($PolicyIds | Where-Object { $Allowed -cnotcontains $_ }).Count) { return Out-Reject "PolicyIds may contain only: $($Allowed -join ', ')" }
        $GraphRequest = @{
            uri  = 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy'
            type = 'PATCH'
            body = ConvertTo-Json -Compress -Depth 5 -InputObject @{ defaultUserRolePermissions = @{ permissionGrantPoliciesAssigned = $PolicyIds } }
        }
    } elseif ($Action -eq 'SetAdminConsentRequest') {
        foreach ($Key in $Settings.Keys) {
            if ($Key -cnotin @('IsEnabled', 'NotifyReviewers', 'RemindersEnabled', 'RequestDurationInDays', 'ReviewerUserIds')) { return Out-Reject "$Action does not accept the setting '$Key'." }
        }
        foreach ($Key in @('IsEnabled', 'NotifyReviewers', 'RemindersEnabled')) {
            if ($Settings[$Key] -isnot [bool]) { return Out-Reject "$Key is required and must be true or false." }
        }
        $Reviewers = @($Settings.ReviewerUserIds | Where-Object { $null -ne $_ })
        if (@($Reviewers | Where-Object { $_ -isnot [string] -or $_ -notmatch $GuidPattern }).Count) { return Out-Reject 'ReviewerUserIds must be user object ids.' }
        if ($Settings.IsEnabled -and $Reviewers.Count -eq 0) { return Out-Reject 'Turning the workflow on needs at least one reviewer.' }
        $MinDays = if ($Settings.IsEnabled) { 1 } else { 0 }
        if (-not (Test-IntRange $Settings.RequestDurationInDays $MinDays 60)) { return Out-Reject "RequestDurationInDays must be a whole number from $MinDays to 60." }
        $GraphRequest = @{
            uri  = 'https://graph.microsoft.com/v1.0/policies/adminConsentRequestPolicy'
            type = 'PUT'
            body = ConvertTo-Json -Compress -Depth 6 -InputObject @{
                isEnabled             = $Settings.IsEnabled
                notifyReviewers       = $Settings.NotifyReviewers
                remindersEnabled      = $Settings.RemindersEnabled
                requestDurationInDays = [int]$Settings.RequestDurationInDays
                reviewers             = @($Reviewers | ForEach-Object { @{ query = "/users/$_"; queryType = 'MicrosoftGraph' } })
            }
        }
    } else {
        $Payload = @{}
        foreach ($Key in $Settings.Keys) {
            switch -CaseSensitive ($Key) {
                'LegacyAuthEnabled' {
                    if ($Settings[$Key] -isnot [bool]) { return Out-Reject 'LegacyAuthEnabled must be true or false.' }
                    $Payload.isLegacyAuthProtocolsEnabled = $Settings[$Key]
                }
                'IdleSignOut' {
                    $Idle = $Settings[$Key]
                    if ($Idle.Enabled -isnot [bool]) { return Out-Reject 'IdleSignOut.Enabled must be true or false.' }
                    if ($Idle.Enabled) {
                        if (-not (Test-IntRange $Idle.WarnAfterSeconds 60 86400) -or -not (Test-IntRange $Idle.SignOutAfterSeconds 120 86400) -or $Idle.WarnAfterSeconds -ge $Idle.SignOutAfterSeconds) {
                            return Out-Reject 'IdleSignOut needs WarnAfterSeconds and SignOutAfterSeconds, with the warning first.'
                        }
                        $Payload.idleSessionSignOut = @{ isEnabled = $true; warnAfterInSeconds = [int]$Idle.WarnAfterSeconds; signOutAfterInSeconds = [int]$Idle.SignOutAfterSeconds }
                    } else {
                        $Payload.idleSessionSignOut = @{ isEnabled = $false; warnAfterInSeconds = 0; signOutAfterInSeconds = 0 }
                    }
                }
                default { return Out-Reject "$Action does not accept the setting '$Key'." }
            }
        }
        # SharePoint tenant settings are app-only in CIPP (same call as the DisableSharePointLegacyAuth standard).
        $GraphRequest = @{
            uri   = 'https://graph.microsoft.com/v1.0/admin/sharepoint/settings'
            type  = 'PATCH'
            AsApp = $true
            body  = ConvertTo-Json -Compress -Depth 5 -InputObject $Payload
        }
    }

    try {
        if ($ExoRequest) {
            if ($Action -eq 'RemoveAddinRoleAssignment') {
                # Resolve the one exact assignment; never remove on a partial or ambiguous match.
                $Found = @(New-ExoRequest -tenantid $TenantFilter -cmdlet 'Get-ManagementRoleAssignment' -cmdParams @{ RoleAssignee = $Settings.Policy; Role = $Settings.Role } |
                        Where-Object { $_.Role -eq $Settings.Role -and $_.RoleAssigneeName -eq $Settings.Policy -and $_.RoleAssigneeType -eq 'RoleAssignmentPolicy' })
                if ($Found.Count -ne 1) { return Out-Reject "Expected exactly one assignment of '$($Settings.Role)' to '$($Settings.Policy)', found $($Found.Count). Nothing was changed." }
                $ExoRequest.cmdParams = @{ Identity = [string]$Found[0].Guid; Confirm = $false }
            }
            $null = New-ExoRequest @ExoRequest
        } else {
            $null = New-GraphPOSTRequest @GraphRequest -tenantid $TenantFilter -maxRetries 1
        }
        $Target = if ($Body.Identity -and $ExoRequest) { " on '$($Body.Identity)'" } else { '' }
        $Message = "$Action accepted$Target in ${TenantFilter}: $(($Settings.Keys | Sort-Object) -join ', ')"
        Write-LogMessage -headers $Headers -API $APIName -tenant $TenantFilter -message $Message -Sev 'Info' -LogData $Settings
        return ([HttpResponseContext]@{
                StatusCode = [HttpStatusCode]::OK
                Body       = @{ Results = @{ state = 'success'; action = $Action; resultText = $Message } }
            })
    } catch {
        $ErrorMessage = Get-CippException -Exception $_
        $Message = "$Action failed in ${TenantFilter}: $($ErrorMessage.NormalizedError)"
        Write-LogMessage -headers $Headers -API $APIName -tenant $TenantFilter -message $Message -Sev 'Error' -LogData $ErrorMessage
        return ([HttpResponseContext]@{
                StatusCode = [HttpStatusCode]::InternalServerError
                Body       = @{ Results = @{ state = 'error'; action = $Action; resultText = $Message } }
            })
    }
}
