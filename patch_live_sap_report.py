from pathlib import Path
p = Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi\SBODESK.Agent\AgentAdminEndpoints.cs')
raw = p.read_bytes().decode('utf-8')
nl = '\r\n' if '\r\n' in raw else '\n'
text = raw.replace('\r\n','\n')
old = '''    private static async Task<IResult> GetDailyApprovalReportAsync(
        HttpContext httpContext,
        RequestAuthorizer authorizer,
        ISbodeskDbContextProvider dbContextProvider,
        CancellationToken cancellationToken)
'''
new = '''    private static async Task<IResult> GetDailyApprovalReportAsync(
        HttpContext httpContext,
        RequestAuthorizer authorizer,
        ISbodeskDbContextProvider dbContextProvider,
        ISapTenantConfigProvider tenantConfigProvider,
        SqlSapApprovalsReader sqlApprovalsReader,
        CancellationToken cancellationToken)
'''
if old not in text: raise SystemExit('daily signature not found')
text=text.replace(old,new,1)
text=text.replace('''        return await BuildApprovalReportAsync(httpContext, dbContextProvider, null, cancellationToken);
''','''        return await BuildApprovalReportAsync(
            httpContext,
            dbContextProvider,
            tenantConfigProvider,
            sqlApprovalsReader,
            null,
            cancellationToken);
''',1)
old='''    private static async Task<IResult> GetMyApprovalReportAsync(
        HttpContext httpContext,
        RequestAuthorizer authorizer,
        ISbodeskDbContextProvider dbContextProvider,
        ISapDbConnectionProvider sapConnectionProvider,
        CancellationToken cancellationToken)
'''
new='''    private static async Task<IResult> GetMyApprovalReportAsync(
        HttpContext httpContext,
        RequestAuthorizer authorizer,
        ISbodeskDbContextProvider dbContextProvider,
        ISapDbConnectionProvider sapConnectionProvider,
        ISapTenantConfigProvider tenantConfigProvider,
        SqlSapApprovalsReader sqlApprovalsReader,
        CancellationToken cancellationToken)
'''
if old not in text: raise SystemExit('my signature not found')
text=text.replace(old,new,1)
text=text.replace('''        return await BuildApprovalReportAsync(httpContext, dbContextProvider, approvalUser, cancellationToken);
''','''        return await BuildApprovalReportAsync(
            httpContext,
            dbContextProvider,
            tenantConfigProvider,
            sqlApprovalsReader,
            approvalUser,
            cancellationToken);
''',1)
old='''    private static async Task<IResult> BuildApprovalReportAsync(
        HttpContext httpContext,
        ISbodeskDbContextProvider dbContextProvider,
        ApprovalUserIdentity? approvalUser,
        CancellationToken cancellationToken)
'''
new='''    private static async Task<IResult> BuildApprovalReportAsync(
        HttpContext httpContext,
        ISbodeskDbContextProvider dbContextProvider,
        ISapTenantConfigProvider tenantConfigProvider,
        SqlSapApprovalsReader sqlApprovalsReader,
        ApprovalUserIdentity? approvalUser,
        CancellationToken cancellationToken)
'''
if old not in text: raise SystemExit('build signature not found')
text=text.replace(old,new,1)
old='''        // A company may retain historical rows under an older tenant id. Keep one canonical
        // approval snapshot, preferring the active data tenant, without losing date activity.
        headers = headers
            .GroupBy(h => BuildReportCorrelationKey(h.TenantId, h.ApprovalRequestId), StringComparer.OrdinalIgnoreCase)
            .Select(group => group
                .OrderByDescending(h => string.Equals(h.TenantId, dataTenantId, StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(h => h.LastSeenUtc)
                .First())
            .ToList();
'''
new='''        // The mirror is optimized for pending approvals and can contain a provisional status
        // written by an email/WhatsApp workflow. Overlay the selected report window from SAP
        // OWDD/WDD1 so the status and the actual approving/rejecting user remain authoritative.
        var reportTenantContext = await tenantConfigProvider.GetTenantContextAsync(
            scope.TenantId,
            scope.CompanyDb,
            cancellationToken);
        if (reportTenantContext is null &&
            !string.Equals(dataTenantId, scope.TenantId, StringComparison.OrdinalIgnoreCase))
        {
            reportTenantContext = await tenantConfigProvider.GetTenantContextAsync(
                dataTenantId,
                scope.CompanyDb,
                cancellationToken);
        }

        if (reportTenantContext is not null)
        {
            var liveApprovals = await sqlApprovalsReader.GetApprovalHistoryAsync(
                reportTenantContext,
                localStart,
                localEnd,
                activityApprovalIds,
                cancellationToken);
            headers = MergeLiveSapApprovalState(headers, liveApprovals, dataTenantId, scope.CompanyDb);
        }

        // Approval request ids are SAP-company scoped. Historical tenant ids therefore represent
        // the same SAP approval; keep one canonical row and prefer the active data tenant.
        headers = headers
            .GroupBy(h => h.ApprovalRequestId, StringComparer.OrdinalIgnoreCase)
            .Select(group => group
                .OrderByDescending(h => string.Equals(h.TenantId, dataTenantId, StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(h => h.LastSeenUtc)
                .First())
            .ToList();
'''
if old not in text: raise SystemExit('header canonical block not found')
text=text.replace(old,new,1)
old='''                var hasUnscopedExternalDecisionHistory =
                    allWaDecisionHistoryForHeader.Any(reply => TrimToNull(reply.StepCode) is null &&
                                                               IsReportDecisionConfirmedBySnapshot(authoritativeStatus, reply.Decision)) ||
                    allEmailDecisionHistoryForHeader.Any(reply => TrimToNull(reply.StepCode) is null &&
                                                                  IsReportDecisionConfirmedBySnapshot(authoritativeStatus, reply.Decision));
'''
new='''                // An unscoped legacy reply cannot identify the actor in a multi-stage workflow.
                // It must not suppress the actual SAP step decision (for example CFO approved,
                // CEO rejected). Only use it when this approval has a single concrete step.
                var hasUnscopedExternalDecisionHistory = allowUnscopedFallback &&
                    (allWaDecisionHistoryForHeader.Any(reply => TrimToNull(reply.StepCode) is null &&
                                                                IsReportDecisionConfirmedBySnapshot(authoritativeStatus, reply.Decision)) ||
                     allEmailDecisionHistoryForHeader.Any(reply => TrimToNull(reply.StepCode) is null &&
                                                                   IsReportDecisionConfirmedBySnapshot(authoritativeStatus, reply.Decision)));
'''
if old not in text: raise SystemExit('unscoped decision block not found')
text=text.replace(old,new,1)
# Insert live merge helper before IsReportDecisionConfirmedBySnapshot
marker='''    internal static bool IsReportDecisionConfirmedBySnapshot(string? snapshotStatus, string? decision)
'''
if marker not in text: raise SystemExit('helper marker not found')
helper='''    internal static List<SapApprovalHeaderSnapshot> MergeLiveSapApprovalState(
        IReadOnlyCollection<SapApprovalHeaderSnapshot> mirroredHeaders,
        IReadOnlyCollection<SapApprovalReadModel> liveApprovals,
        string preferredTenantId,
        string companyDb)
    {
        var merged = mirroredHeaders.ToList();
        foreach (var live in liveApprovals.Where(item => !string.IsNullOrWhiteSpace(item.ApprovalRequestId)))
        {
            var target = merged
                .Where(header => string.Equals(header.ApprovalRequestId, live.ApprovalRequestId, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(header => string.Equals(header.TenantId, preferredTenantId, StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(header => header.LastSeenUtc)
                .FirstOrDefault();

            if (target is null)
            {
                target = new SapApprovalHeaderSnapshot
                {
                    TenantId = preferredTenantId,
                    CompanyDb = companyDb,
                    ApprovalRequestId = live.ApprovalRequestId
                };
                merged.Add(target);
            }

            target.ObjectType = live.ObjectType ?? target.ObjectType;
            target.DocEntry = live.DocEntry ?? target.DocEntry;
            target.DraftKey = live.DraftKey ?? target.DraftKey;
            target.DocNum = live.DocNum ?? target.DocNum;
            if (NormalizeApprovalStatus(live.Status) is not null)
            {
                target.Status = live.Status;
            }
            target.CreateDate = live.CreateDate ?? target.CreateDate;
            target.UpdateDate = live.UpdateDate ?? target.UpdateDate;
            target.Remarks = live.Remarks ?? target.Remarks;
            target.TemplateId = live.TemplateId ?? target.TemplateId;
            target.TemplateName = live.TemplateName ?? target.TemplateName;
            target.Source = string.IsNullOrWhiteSpace(live.Source) ? "SAP-LIVE-REPORT" : $"SAP-LIVE-REPORT:{live.Source}";
            target.LastSeenUtc = DateTimeOffset.UtcNow;
            target.IsRemoved = !IsPendingApprovalStatus(target.Status);

            target.Steps.Clear();
            foreach (var liveStep in live.Steps)
            {
                target.Steps.Add(new SapApprovalStepSnapshot
                {
                    TenantId = target.TenantId,
                    CompanyDb = target.CompanyDb,
                    ApprovalRequestId = target.ApprovalRequestId,
                    StepCode = liveStep.StepCode,
                    StepSeq = liveStep.StepSeq,
                    ApproverUserId = liveStep.ApproverUserId,
                    ApproverCode = liveStep.ApproverCode,
                    ApproverName = liveStep.ApproverName,
                    StepStatus = liveStep.StepStatus,
                    UpdateDate = liveStep.UpdateDate,
                    EMID = liveStep.EMID,
                    LastSeenUtc = target.LastSeenUtc
                });
            }
        }

        return merged;
    }

'''
text=text.replace(marker,helper+marker,1)
p.write_bytes(text.replace('\n',nl).encode('utf-8'))
print('patched approval report with live SAP overlay and multi-stage attribution')
