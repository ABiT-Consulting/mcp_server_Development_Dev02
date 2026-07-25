from pathlib import Path
p=Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi.Tests\EmailApprovalReplyProcessorJobTests.cs')
raw=p.read_bytes().decode('utf-8')
nl='\r\n' if '\r\n' in raw else '\n'
text=raw.replace('\r\n','\n')
needle='''        reply.ProcessStatus.Should().Be(ApprovalReplyConstants.Statuses.Processed);
    }

    private sealed class TestHarness'''
insert='''        reply.ProcessStatus.Should().Be(ApprovalReplyConstants.Statuses.Processed);

        var mirroredApproval = await harness.DbContext.SapApprovalHeaderSnapshots
            .Include(header => header.Steps)
            .SingleAsync();
        mirroredApproval.Status.Should().Be(SapApprovalStatus.Pending);
        mirroredApproval.IsRemoved.Should().BeFalse();
        mirroredApproval.Steps.Should().OnlyContain(step => step.StepStatus == SapApprovalStatus.Pending);
    }

    private sealed class TestHarness'''
if needle not in text:
    raise SystemExit('target test tail not found')
text=text.replace(needle,insert,1)
p.write_bytes(text.replace('\n',nl).encode('utf-8'))
print('added no provisional snapshot mutation assertions')
