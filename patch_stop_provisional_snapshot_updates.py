from pathlib import Path
files = [
    Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi\SBODESK.Messaging\Jobs\EmailApprovalReplyProcessorJob.cs'),
    Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi\SBODESK.Messaging\Services\ApprovalCrossChannelNotifier.cs')
]
for p in files:
    raw=p.read_bytes().decode('utf-8')
    nl='\r\n' if '\r\n' in raw else '\n'
    text=raw.replace('\r\n','\n')
    if p.name == 'EmailApprovalReplyProcessorJob.cs':
        old='''                    await MarkApprovalSnapshotResolvedAsync(dbContext, outbound, parse.Decision, ct);
'''
        if old not in text: raise SystemExit('email snapshot call not found')
        text=text.replace(old,'''                    // Do not write a provisional final status into the SAP mirror here.
                    // Multi-stage approvals can continue to another approver; OWDD/WDD1 remains authoritative.
''',1)
    else:
        old='''        await MarkApprovalSnapshotResolvedAsync(dbContext, tenantId, companyDb, approvalRequestId, stepCode, normalizedDecision, cancellationToken);

'''
        if old not in text: raise SystemExit('cross-channel snapshot call not found')
        text=text.replace(old,'''        // Messaging acknowledgements must not finalize the mirrored SAP approval.
        // The next SAP snapshot/live report read supplies the real multi-stage result and actor.

''',1)
    p.write_bytes(text.replace('\n',nl).encode('utf-8'))
print('stopped messaging workflows from overwriting SAP approval snapshots')
