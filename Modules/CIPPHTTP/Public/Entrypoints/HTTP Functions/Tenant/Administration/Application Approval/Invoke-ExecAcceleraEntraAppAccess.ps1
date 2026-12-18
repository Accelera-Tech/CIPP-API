function Invoke-ExecAcceleraEntraAppAccess {
    <#
    .FUNCTIONALITY
        Entrypoint
    .ROLE
        Tenant.Application.ReadWrite
    .DESCRIPTION
        Accelera fork (accelera-platform #6589). Narrow, allow-listed writes that approve a
        third-party enterprise app for NAMED users in a GDAP client tenant:

          CreateServicePrincipal  POST   /servicePrincipals                         { appId }
          SetAssignmentRequired   PATCH  /servicePrincipals/{id}                    { appRoleAssignmentRequired }
          AssignUser              POST   /servicePrincipals/{id}/appRoleAssignedTo  { principalId, resourceId, appRoleId }
          UnassignUser            DELETE /servicePrincipals/{id}/appRoleAssignedTo/{assignmentId}
          CreateGrant             POST   /oauth2PermissionGrants                    { clientId, consentType, principalId, resourceId, scope }
          UpdateGrant             PATCH  /oauth2PermissionGrants/{id}               { scope }
          DeleteGrant             DELETE /oauth2PermissionGrants/{id}

        Every call runs on CIPP-SAM's DELEGATED token, i.e. through the partner's GDAP
        relationship and bounded by the roles it delegates. It never uses -AsApp and never a
        client admin account. Every identifier is validated before it reaches a Graph URL or
        body, and a tenant-wide (AllPrincipals) grant is refused unless TenantWide is true.
        The caller (the Accelera MCP) owns authorisation, confirmation and read-back; this
        endpoint only performs the one write it is asked for and reports Graph's answer.
    #>
    [CmdletBinding()]
    param($Request, $TriggerMetadata)

    $APIName = $Request.Params.CIPPEndpoint
    $Headers = $Request.Headers
    $Body = $Request.Body

    $GuidPattern = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    # A grant id is an opaque base64url string (e.g. qM2-PbASm0Oc...), not a GUID.
    $GrantIdPattern = '^[A-Za-z0-9_-]{20,128}$'
    # Space-separated delegated scope names only: no quotes, commas, slashes or OData.
    $ScopePattern = '^[A-Za-z0-9._-]{1,120}( [A-Za-z0-9._-]{1,120}){0,49}$'
    $ValidActions = @('CreateServicePrincipal', 'SetAssignmentRequired', 'AssignUser', 'UnassignUser', 'CreateGrant', 'UpdateGrant', 'DeleteGrant')
    $Graph = 'https://graph.microsoft.com/v1.0'

    function Out-Reject([string]$Message) {
        return ([HttpResponseContext]@{
                StatusCode = [HttpStatusCode]::BadRequest
                Body       = @{ Results = @{ state = 'error'; resultText = $Message } }
            })
    }
    function Test-Guid($Value) { return ($Value -is [string] -and $Value -match $GuidPattern) }

    $TenantFilter = $Body.tenantFilter
    $Action = $Body.Action
    if (-not $TenantFilter -or $TenantFilter -eq 'AllTenants') { return Out-Reject 'tenantFilter is required and must name exactly one tenant.' }
    if ($ValidActions -cnotcontains $Action) { return Out-Reject "Invalid Action '$Action'. Valid actions: $($ValidActions -join ', ')" }

    $Type = 'POST'
    $Uri = $null
    $Payload = $null

    switch ($Action) {
        'CreateServicePrincipal' {
            if (-not (Test-Guid $Body.AppId)) { return Out-Reject 'AppId must be a GUID.' }
            $Uri = "$Graph/servicePrincipals"
            $Payload = @{ appId = $Body.AppId }
        }
        'SetAssignmentRequired' {
            if (-not (Test-Guid $Body.ServicePrincipalId)) { return Out-Reject 'ServicePrincipalId must be a GUID.' }
            if ($Body.Value -isnot [bool]) { return Out-Reject 'Value must be a JSON boolean (true or false).' }
            $Type = 'PATCH'
            $Uri = "$Graph/servicePrincipals/$($Body.ServicePrincipalId)"
            $Payload = @{ appRoleAssignmentRequired = [bool]$Body.Value }
        }
        'AssignUser' {
            if (-not (Test-Guid $Body.ServicePrincipalId)) { return Out-Reject 'ServicePrincipalId must be a GUID.' }
            if (-not (Test-Guid $Body.UserId)) { return Out-Reject 'UserId must be a GUID (the user object id).' }
            $AppRoleId = if ($Body.AppRoleId) { $Body.AppRoleId } else { '00000000-0000-0000-0000-000000000000' }
            if (-not (Test-Guid $AppRoleId)) { return Out-Reject 'AppRoleId must be a GUID.' }
            $Uri = "$Graph/servicePrincipals/$($Body.ServicePrincipalId)/appRoleAssignedTo"
            $Payload = @{ principalId = $Body.UserId; resourceId = $Body.ServicePrincipalId; appRoleId = $AppRoleId }
        }
        'UnassignUser' {
            if (-not (Test-Guid $Body.ServicePrincipalId)) { return Out-Reject 'ServicePrincipalId must be a GUID.' }
            if ($Body.AssignmentId -isnot [string] -or $Body.AssignmentId -notmatch $GrantIdPattern) { return Out-Reject 'AssignmentId is malformed.' }
            $Type = 'DELETE'
            $Uri = "$Graph/servicePrincipals/$($Body.ServicePrincipalId)/appRoleAssignedTo/$($Body.AssignmentId)"
        }
        'CreateGrant' {
            if (-not (Test-Guid $Body.ClientId)) { return Out-Reject 'ClientId must be the GUID of the client service principal.' }
            if (-not (Test-Guid $Body.ResourceId)) { return Out-Reject 'ResourceId must be the GUID of the resource service principal.' }
            if ($Body.Scope -isnot [string] -or $Body.Scope -notmatch $ScopePattern) { return Out-Reject 'Scope must be space-separated permission names.' }
            if ($Body.ConsentType -ceq 'Principal') {
                if (-not (Test-Guid $Body.PrincipalId)) { return Out-Reject 'PrincipalId must be a GUID for a Principal grant.' }
                $Payload = @{ clientId = $Body.ClientId; consentType = 'Principal'; principalId = $Body.PrincipalId; resourceId = $Body.ResourceId; scope = $Body.Scope }
            } elseif ($Body.ConsentType -ceq 'AllPrincipals') {
                if ($Body.TenantWide -ne $true) { return Out-Reject 'An AllPrincipals (tenant-wide) grant requires TenantWide = true.' }
                if ($Body.PrincipalId) { return Out-Reject 'An AllPrincipals grant must not carry a PrincipalId.' }
                $Payload = @{ clientId = $Body.ClientId; consentType = 'AllPrincipals'; resourceId = $Body.ResourceId; scope = $Body.Scope }
            } else {
                return Out-Reject "ConsentType must be 'Principal' or 'AllPrincipals'."
            }
            $Uri = "$Graph/oauth2PermissionGrants"
        }
        'UpdateGrant' {
            if ($Body.GrantId -isnot [string] -or $Body.GrantId -notmatch $GrantIdPattern) { return Out-Reject 'GrantId is malformed.' }
            if ($Body.Scope -isnot [string] -or $Body.Scope -notmatch $ScopePattern) { return Out-Reject 'Scope must be space-separated permission names.' }
            $Type = 'PATCH'
            $Uri = "$Graph/oauth2PermissionGrants/$($Body.GrantId)"
            $Payload = @{ scope = $Body.Scope }
        }
        'DeleteGrant' {
            if ($Body.GrantId -isnot [string] -or $Body.GrantId -notmatch $GrantIdPattern) { return Out-Reject 'GrantId is malformed.' }
            $Type = 'DELETE'
            $Uri = "$Graph/oauth2PermissionGrants/$($Body.GrantId)"
        }
    }

    $PostParams = @{ uri = $Uri; tenantid = $TenantFilter; type = $Type }
    if ($Payload) { $PostParams.body = ($Payload | ConvertTo-Json -Depth 5 -Compress) }

    try {
        # Delegated (GDAP) token: no -AsApp. maxRetries 1 so a write is never silently replayed.
        $Response = New-GraphPOSTRequest @PostParams -maxRetries 1
        $Message = "$Action succeeded in $TenantFilter"
        Write-LogMessage -headers $Headers -API $APIName -tenant $TenantFilter -message $Message -Sev 'Info'
        $Created = $null
        if ($Response -and $Response.id) {
            $Created = @{ id = $Response.id }
            foreach ($Key in @('appId', 'displayName', 'principalId', 'resourceId', 'appRoleId', 'clientId', 'consentType', 'scope')) {
                if ($null -ne $Response.$Key) { $Created[$Key] = $Response.$Key }
            }
        }
        return ([HttpResponseContext]@{
                StatusCode = [HttpStatusCode]::OK
                Body       = @{ Results = @{ state = 'success'; action = $Action; resultText = $Message; created = $Created } }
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
