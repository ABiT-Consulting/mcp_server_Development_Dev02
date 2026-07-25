from pathlib import Path
p = Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi\SBODESK.Approvals\Readers\SqlSapApprovalsReader.cs')
raw = p.read_bytes().decode('utf-8')
newline = '\r\n' if '\r\n' in raw else '\n'
text = raw.replace('\r\n','\n')
start_marker = '''        var approvals = new Dictionary<string, SapApprovalReadModel>(StringComparer.OrdinalIgnoreCase);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
'''
start = text.index(start_marker)
end_marker = '''        _logger.LogInformation("SQL approvals fetched {Count} for tenant {TenantId}.", approvals.Count, context.TenantId);
        return approvals.Values.ToList();
    }

    private async Task<string> BuildPendingApprovalsQueryAsync'''
end = text.index(end_marker, start)
parsing_body = text[start:end]
replacement = '''        return await ReadApprovalsAsync(connection, command, context, cancellationToken);
    }

    public async Task<IReadOnlyList<SapApprovalReadModel>> GetApprovalHistoryAsync(
        TenantContext context,
        DateTime fromLocal,
        DateTime toLocal,
        IReadOnlyCollection<string> includeApprovalRequestIds,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(context.CompanyDb))
        {
            return Array.Empty<SapApprovalReadModel>();
        }

        var approvalIds = includeApprovalRequestIds
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(500)
            .ToList();
        if (approvalIds.Count == 0 && toLocal <= fromLocal)
        {
            return Array.Empty<SapApprovalReadModel>();
        }

        try
        {
            await using var connection = await _connectionProvider.OpenConnectionAsync(context, cancellationToken);
            await using var command = connection.CreateCommand();
            var queryTemplate = await BuildPendingApprovalsQueryAsync(connection, cancellationToken);
            var whereIndex = queryTemplate.LastIndexOf("\nWHERE ", StringComparison.OrdinalIgnoreCase);
            if (whereIndex < 0)
            {
                throw new InvalidOperationException("Could not locate SAP approval query predicate.");
            }

            var isHana = connection is OdbcConnection;
            var parameterIndex = 0;
            string Bind(object value)
            {
                var parameterName = isHana ? $"P{parameterIndex}" : $"@P{parameterIndex}";
                parameterIndex++;
                AddParameter(command, parameterName, value);
                return isHana ? "?" : parameterName;
            }

            var predicates = new List<string>();
            var approvalIdColumn = isHana ? "T0.\"WddCode\"" : "T0.[WddCode]";
            if (approvalIds.Count > 0)
            {
                var placeholders = approvalIds.Select(id => Bind(id));
                predicates.Add($"{approvalIdColumn} IN ({string.Join(", ", placeholders)})");
            }

            if (toLocal > fromLocal)
            {
                var headerCreateDateColumn = isHana ? "T0.\"CreateDate\"" : "T0.[CreateDate]";
                predicates.Add($"({headerCreateDateColumn} >= {Bind(fromLocal)} AND {headerCreateDateColumn} < {Bind(toLocal)})");

                var hasHeaderUpdateDate = connection switch
                {
                    OdbcConnection odbc => await HasColumnAsync(odbc, "OWDD", "UpdateDate", cancellationToken),
                    SqlConnection sql => await HasColumnAsync(sql, "OWDD", "UpdateDate", cancellationToken),
                    _ => false
                };
                if (hasHeaderUpdateDate)
                {
                    var headerUpdateDateColumn = isHana ? "T0.\"UpdateDate\"" : "T0.[UpdateDate]";
                    predicates.Add($"({headerUpdateDateColumn} >= {Bind(fromLocal)} AND {headerUpdateDateColumn} < {Bind(toLocal)})");
                }

                var hasStepUpdateDate = connection switch
                {
                    OdbcConnection odbc => await HasColumnAsync(odbc, "WDD1", "UpdateDate", cancellationToken),
                    SqlConnection sql => await HasColumnAsync(sql, "WDD1", "UpdateDate", cancellationToken),
                    _ => false
                };
                if (hasStepUpdateDate)
                {
                    var stepUpdateDateColumn = isHana ? "T4.\"UpdateDate\"" : "T4.[UpdateDate]";
                    predicates.Add($"({stepUpdateDateColumn} >= {Bind(fromLocal)} AND {stepUpdateDateColumn} < {Bind(toLocal)})");
                }
            }

            if (predicates.Count == 0)
            {
                return Array.Empty<SapApprovalReadModel>();
            }

            command.CommandText = queryTemplate[..whereIndex] + "\nWHERE (" + string.Join(" OR ", predicates) + ");";
            return await ReadApprovalsAsync(connection, command, context, cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Could not read SAP approval history for tenant {TenantId} company {CompanyDb}; report will use mirrored snapshots.",
                context.TenantId,
                context.CompanyDb);
            return Array.Empty<SapApprovalReadModel>();
        }
    }

    private async Task<IReadOnlyList<SapApprovalReadModel>> ReadApprovalsAsync(
        DbConnection connection,
        DbCommand command,
        TenantContext context,
        CancellationToken cancellationToken)
    {
'''+parsing_body+'''        _logger.LogInformation("SQL approvals fetched {Count} for tenant {TenantId}.", approvals.Count, context.TenantId);
        return approvals.Values.ToList();
    }

    private async Task<string> BuildPendingApprovalsQueryAsync'''
text = text[:start] + replacement + text[end+len(end_marker)-len('    private async Task<string> BuildPendingApprovalsQueryAsync'):]
# The replacement includes the method declaration text, ensure no duplication artifacts.
text = text.replace('private async Task<string> BuildPendingApprovalsQueryAsyncprivate async Task<string> BuildPendingApprovalsQueryAsync', 'private async Task<string> BuildPendingApprovalsQueryAsync')
p.write_bytes(text.replace('\n', newline).encode('utf-8'))
print('patched SqlSapApprovalsReader with live history reader')
