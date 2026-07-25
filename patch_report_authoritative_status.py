from pathlib import Path

p = Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi\SBODESK.Agent\AgentAdminEndpoints.cs')
text = p.read_text(encoding='utf-8').replace('\r\n', '\n')

old = '''        headers = headers
            .GroupBy(h => h.ApprovalRequestId, StringComparer.OrdinalIgnoreCase)
            .Select(group => group
                .OrderByDescending(h => string.Equals(h.TenantId, dataTenantId, StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(h => h.LastSeenUtc)
                .First())
            .ToList();
'''
new = '''        headers = headers
            .GroupBy(h => BuildReportCorrelationKey(h.TenantId, h.ApprovalRequestId), StringComparer.OrdinalIgnoreCase)
            .Select(group => group
                .OrderByDescending(h => string.Equals(h.TenantId, dataTenantId, StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(h => h.LastSeenUtc)
                .First())
            .ToList();
'''
if old not in text:
    raise SystemExit('header grouping block not found')
text = text.replace(old, new, 1)

old = '''        if (approvalUser is not null)
        {
            headers = headers
                .Where(h => h.Steps.Any(step => MatchesApprover(step, approvalUser)))
                .ToList();
        }

        var reportApprovalIds = headers
'''
new = '''        if (approvalUser is not null)
        {
            headers = headers
                .Where(h => h.Steps.Any(step => MatchesApprover(step, approvalUser)))
                .ToList();
        }

        var headerCountByApprovalId = headers
            .GroupBy(header => header.ApprovalRequestId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.Count(), StringComparer.OrdinalIgnoreCase);

        var reportApprovalIds = headers
'''
if old not in text:
    raise SystemExit('header count insertion point not found')
text = text.replace(old, new, 1)

old = '''        var waRepliesByApproval = waReplies
            .GroupBy(r => r.ApprovalRequestId ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var emailRepliesByApproval = emailReplies
            .GroupBy(r => r.ApprovalRequestId ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var waMessagesByApproval = waMessages
            .GroupBy(m => m.CorrelationId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var emailMessagesByApproval = emailMessages
            .GroupBy(m => m.CorrelationId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var successfulWaDecisionsByApproval = successfulWaDecisionHistory
            .GroupBy(reply => reply.ApprovalRequestId ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var successfulEmailDecisionsByApproval = successfulEmailDecisionHistory
            .GroupBy(reply => reply.ApprovalRequestId ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
'''
new = '''        var waRepliesByApproval = waReplies
            .GroupBy(r => r.ApprovalRequestId ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var waRepliesByCorrelation = waReplies
            .GroupBy(r => BuildReportCorrelationKey(r.TenantId, r.ApprovalRequestId), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var emailRepliesByApproval = emailReplies
            .GroupBy(r => r.ApprovalRequestId ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var emailRepliesByCorrelation = emailReplies
            .GroupBy(r => BuildReportCorrelationKey(r.TenantId, r.ApprovalRequestId), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var waMessagesByApproval = waMessages
            .GroupBy(m => m.CorrelationId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var waMessagesByCorrelation = waMessages
            .GroupBy(m => BuildReportCorrelationKey(m.TenantId, m.CorrelationId), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var emailMessagesByApproval = emailMessages
            .GroupBy(m => m.CorrelationId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var emailMessagesByCorrelation = emailMessages
            .GroupBy(m => BuildReportCorrelationKey(m.TenantId, m.CorrelationId), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var successfulWaDecisionsByApproval = successfulWaDecisionHistory
            .GroupBy(reply => reply.ApprovalRequestId ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var successfulWaDecisionsByCorrelation = successfulWaDecisionHistory
            .GroupBy(reply => BuildReportCorrelationKey(reply.TenantId, reply.ApprovalRequestId), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var successfulEmailDecisionsByApproval = successfulEmailDecisionHistory
            .GroupBy(reply => reply.ApprovalRequestId ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
        var successfulEmailDecisionsByCorrelation = successfulEmailDecisionHistory
            .GroupBy(reply => BuildReportCorrelationKey(reply.TenantId, reply.ApprovalRequestId), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.OrdinalIgnoreCase);
'''
if old not in text:
    raise SystemExit('dictionary block not found')
text = text.replace(old, new, 1)

old = '''            var hasUnscopedActivity =
                (waRepliesByApproval.TryGetValue(header.ApprovalRequestId, out var unscopedWaReplies) &&
                 unscopedWaReplies.Any(reply => TrimToNull(reply.StepCode) is null)) ||
                (emailRepliesByApproval.TryGetValue(header.ApprovalRequestId, out var unscopedEmailReplies) &&
                 unscopedEmailReplies.Any(reply => TrimToNull(reply.StepCode) is null)) ||
                (waMessagesByApproval.TryGetValue(header.ApprovalRequestId, out var unscopedWaMessages) &&
                 unscopedWaMessages.Any(message => TrimToNull(message.CorrelationStep) is null)) ||
                (emailMessagesByApproval.TryGetValue(header.ApprovalRequestId, out var unscopedEmailMessages) &&
                 unscopedEmailMessages.Any(message => TrimToNull(message.CorrelationStep) is null));

            if (approvalUser is null && (displaySteps.Count == 0 || hasUnscopedActivity))
'''
new = '''            var correlationKey = BuildReportCorrelationKey(header.TenantId, header.ApprovalRequestId);
            var allowCrossTenantFallback = headerCountByApprovalId.TryGetValue(header.ApprovalRequestId, out var headerCount) &&
                                           headerCount == 1;

            var allWaRepliesForHeader = waRepliesByCorrelation.TryGetValue(correlationKey, out var exactWaReplies)
                ? exactWaReplies
                : allowCrossTenantFallback && waRepliesByApproval.TryGetValue(header.ApprovalRequestId, out var fallbackWaReplies)
                    ? fallbackWaReplies
                    : [];
            var allEmailRepliesForHeader = emailRepliesByCorrelation.TryGetValue(correlationKey, out var exactEmailReplies)
                ? exactEmailReplies
                : allowCrossTenantFallback && emailRepliesByApproval.TryGetValue(header.ApprovalRequestId, out var fallbackEmailReplies)
                    ? fallbackEmailReplies
                    : [];
            var allWaMessagesForHeader = waMessagesByCorrelation.TryGetValue(correlationKey, out var exactWaMessages)
                ? exactWaMessages
                : allowCrossTenantFallback && waMessagesByApproval.TryGetValue(header.ApprovalRequestId, out var fallbackWaMessages)
                    ? fallbackWaMessages
                    : [];
            var allEmailMessagesForHeader = emailMessagesByCorrelation.TryGetValue(correlationKey, out var exactEmailMessages)
                ? exactEmailMessages
                : allowCrossTenantFallback && emailMessagesByApproval.TryGetValue(header.ApprovalRequestId, out var fallbackEmailMessages)
                    ? fallbackEmailMessages
                    : [];
            var allWaDecisionHistoryForHeader = successfulWaDecisionsByCorrelation.TryGetValue(correlationKey, out var exactWaDecisionHistory)
                ? exactWaDecisionHistory
                : allowCrossTenantFallback && successfulWaDecisionsByApproval.TryGetValue(header.ApprovalRequestId, out var fallbackWaDecisionHistory)
                    ? fallbackWaDecisionHistory
                    : [];
            var allEmailDecisionHistoryForHeader = successfulEmailDecisionsByCorrelation.TryGetValue(correlationKey, out var exactEmailDecisionHistory)
                ? exactEmailDecisionHistory
                : allowCrossTenantFallback && successfulEmailDecisionsByApproval.TryGetValue(header.ApprovalRequestId, out var fallbackEmailDecisionHistory)
                    ? fallbackEmailDecisionHistory
                    : [];

            var hasUnscopedActivity =
                allWaRepliesForHeader.Any(reply => TrimToNull(reply.StepCode) is null) ||
                allEmailRepliesForHeader.Any(reply => TrimToNull(reply.StepCode) is null) ||
                allWaMessagesForHeader.Any(message => TrimToNull(message.CorrelationStep) is null) ||
                allEmailMessagesForHeader.Any(message => TrimToNull(message.CorrelationStep) is null);

            if (approvalUser is null && (displaySteps.Count == 0 || hasUnscopedActivity))
'''
if old not in text:
    raise SystemExit('unscoped activity block not found')
text = text.replace(old, new, 1)

old = '''                var rowWaReplies = waRepliesByApproval.TryGetValue(header.ApprovalRequestId, out var waReplyList)
                    ? waReplyList.Where(r => MatchesRowStep(r.StepCode)).ToList()
                    : new List<ApprovalReply>();
                var rowEmailReplies = emailRepliesByApproval.TryGetValue(header.ApprovalRequestId, out var emailReplyList)
                    ? emailReplyList.Where(r => MatchesRowStep(r.StepCode)).ToList()
                    : new List<ApprovalEmailReply>();
                var rowWaMessages = waMessagesByApproval.TryGetValue(header.ApprovalRequestId, out var waMessageList)
                    ? waMessageList.Where(m => MatchesRowStep(m.CorrelationStep)).ToList()
                    : new List<OutboundMessage>();
                var rowEmailMessages = emailMessagesByApproval.TryGetValue(header.ApprovalRequestId, out var emailMessageList)
                    ? emailMessageList.Where(m => MatchesRowStep(m.CorrelationStep)).ToList()
                    : new List<EmailOutboundMessage>();
                var rowWaDecisionHistory = successfulWaDecisionsByApproval.TryGetValue(header.ApprovalRequestId, out var waDecisionHistory)
                    ? waDecisionHistory.Where(reply => MatchesRowStep(reply.StepCode)).ToList()
                    : new List<ApprovalReply>();
                var rowEmailDecisionHistory = successfulEmailDecisionsByApproval.TryGetValue(header.ApprovalRequestId, out var emailDecisionHistory)
                    ? emailDecisionHistory.Where(reply => MatchesRowStep(reply.StepCode)).ToList()
                    : new List<ApprovalEmailReply>();

                var waDecision = rowWaReplies
                    .Where(r => IsSuccessfulApprovalDecision(r.Decision, r.Status, r.ErrorMessage))
'''
new = '''                var authoritativeStatus = ResolveReportItemStatus(header, displayStep);
                var rowWaReplies = allWaRepliesForHeader
                    .Where(r => MatchesRowStep(r.StepCode))
                    .ToList();
                var rowEmailReplies = allEmailRepliesForHeader
                    .Where(r => MatchesRowStep(r.StepCode))
                    .ToList();
                var rowWaMessages = allWaMessagesForHeader
                    .Where(m => MatchesRowStep(m.CorrelationStep))
                    .ToList();
                var rowEmailMessages = allEmailMessagesForHeader
                    .Where(m => MatchesRowStep(m.CorrelationStep))
                    .ToList();
                var rowWaDecisionHistory = allWaDecisionHistoryForHeader
                    .Where(reply => MatchesRowStep(reply.StepCode) &&
                                    IsReportDecisionConfirmedBySnapshot(authoritativeStatus, reply.Decision))
                    .ToList();
                var rowEmailDecisionHistory = allEmailDecisionHistoryForHeader
                    .Where(reply => MatchesRowStep(reply.StepCode) &&
                                    IsReportDecisionConfirmedBySnapshot(authoritativeStatus, reply.Decision))
                    .ToList();

                var waDecision = rowWaReplies
                    .Where(r => IsSuccessfulApprovalDecision(r.Decision, r.Status, r.ErrorMessage) &&
                                IsReportDecisionConfirmedBySnapshot(authoritativeStatus, r.Decision))
'''
if old not in text:
    raise SystemExit('row activity block not found')
text = text.replace(old, new, 1)

old = '''                var emailDecision = rowEmailReplies
                    .Where(r => IsSuccessfulApprovalDecision(r.Decision, r.ProcessStatus, r.ErrorMessage))
'''
new = '''                var emailDecision = rowEmailReplies
                    .Where(r => IsSuccessfulApprovalDecision(r.Decision, r.ProcessStatus, r.ErrorMessage) &&
                                IsReportDecisionConfirmedBySnapshot(authoritativeStatus, r.Decision))
'''
if old not in text:
    raise SystemExit('email decision filter not found')
text = text.replace(old, new, 1)

old = '''                var portalStatus = ResolveReportItemStatus(header, displayStep);
                var portalDecisionAt = displayStep?.UpdateDate ?? header.UpdateDate;
                var hasUnscopedExternalDecisionHistory =
                    (successfulWaDecisionsByApproval.TryGetValue(header.ApprovalRequestId, out var allWaDecisionHistory) &&
                     allWaDecisionHistory.Any(reply => TrimToNull(reply.StepCode) is null)) ||
                    (successfulEmailDecisionsByApproval.TryGetValue(header.ApprovalRequestId, out var allEmailDecisionHistory) &&
                     allEmailDecisionHistory.Any(reply => TrimToNull(reply.StepCode) is null));
'''
new = '''                var portalStatus = authoritativeStatus;
                var portalDecisionAt = displayStep?.UpdateDate ?? header.UpdateDate;
                var hasUnscopedExternalDecisionHistory =
                    allWaDecisionHistoryForHeader.Any(reply => TrimToNull(reply.StepCode) is null &&
                                                               IsReportDecisionConfirmedBySnapshot(authoritativeStatus, reply.Decision)) ||
                    allEmailDecisionHistoryForHeader.Any(reply => TrimToNull(reply.StepCode) is null &&
                                                                  IsReportDecisionConfirmedBySnapshot(authoritativeStatus, reply.Decision));
'''
if old not in text:
    raise SystemExit('portal status block not found')
text = text.replace(old, new, 1)

old = '''        var items = projectedItems
            .GroupBy(item => $"{item.ApprovalRequestId}::{item.StepKey}::{item.ApproverCode}", StringComparer.OrdinalIgnoreCase)
'''
new = '''        var items = projectedItems
            .GroupBy(item => $"{BuildReportDocumentKey(item.ObjectType, item.DocEntry, item.DraftKey, item.DocNum, item.ApprovalRequestId)}::{item.StepKey}::{item.ApproverCode ?? item.ApproverName}", StringComparer.OrdinalIgnoreCase)
'''
if old not in text:
    raise SystemExit('final item grouping block not found')
text = text.replace(old, new, 1)

marker = '''    private static string BuildReportDocumentKey(string? objectType, int? docEntry, int? draftKey, string? docNum, string approvalRequestId)
'''
helpers = '''    internal static string BuildReportCorrelationKey(string? tenantId, string? approvalRequestId)
        => $"{TrimToNull(tenantId) ?? "unknown"}::{TrimToNull(approvalRequestId) ?? "unknown"}";

    internal static bool IsReportDecisionConfirmedBySnapshot(string? snapshotStatus, string? decision)
    {
        var normalizedSnapshotStatus = NormalizeApprovalStatus(snapshotStatus);
        var normalizedDecision = NormalizeApprovalStatus(decision);
        return IsFinalApprovalStatus(normalizedSnapshotStatus) &&
               string.Equals(normalizedSnapshotStatus, normalizedDecision, StringComparison.OrdinalIgnoreCase);
    }

'''
if marker not in text:
    raise SystemExit('helper marker not found')
text = text.replace(marker, helpers + marker, 1)

p.write_text(text, encoding='utf-8')
print('patched report to use tenant-safe correlation and SAP-confirmed status')
