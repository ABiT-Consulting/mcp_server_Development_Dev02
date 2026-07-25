from pathlib import Path
email = Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi\SBODESK.Messaging\Jobs\EmailApprovalReplyProcessorJob.cs')
raw=email.read_bytes().decode('utf-8'); nl='\r\n' if '\r\n' in raw else '\n'; text=raw.replace('\r\n','\n')
start=text.index('    private static async Task MarkApprovalSnapshotResolvedAsync(')
end=text.index('    private async Task SendAckAsync(', start)
text=text[:start]+text[end:]
email.write_bytes(text.replace('\n',nl).encode('utf-8'))

cross = Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi\SBODESK.Messaging\Services\ApprovalCrossChannelNotifier.cs')
raw=cross.read_bytes().decode('utf-8'); nl='\r\n' if '\r\n' in raw else '\n'; text=raw.replace('\r\n','\n')
start=text.index('    private static async Task MarkApprovalSnapshotResolvedAsync(')
end=text.index('    private static async Task<EmailMessageContent> BuildEmailAckMessageAsync(', start)
text=text[:start]+text[end:]
cross.write_bytes(text.replace('\n',nl).encode('utf-8'))
print('removed dead provisional snapshot mutation helpers')
