from pathlib import Path
p=Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi.Tests\AgentAdminEndpointsTests.cs')
text=p.read_text(encoding='utf-8').replace('\r\n','\n')
marker='''    [Fact]
    public void IsPortalDecisionActivity_IgnoresSnapshotUpdate_WhenEmailOrWhatsAppDecisionExists()
'''
insert='''    [Fact]
    public void IsReportDecisionConfirmedBySnapshot_DoesNotShowRejected_WhenSapIsPending()
    {
        AgentAdminEndpoints.IsReportDecisionConfirmedBySnapshot(
                SapApprovalStatus.Pending,
                ApprovalReplyConstants.Decisions.Reject)
            .Should()
            .BeFalse();
    }

    [Fact]
    public void IsReportDecisionConfirmedBySnapshot_ShowsRejected_WhenSapConfirmsRejected()
    {
        AgentAdminEndpoints.IsReportDecisionConfirmedBySnapshot(
                SapApprovalStatus.Rejected,
                ApprovalReplyConstants.Decisions.Reject)
            .Should()
            .BeTrue();
    }

    [Fact]
    public void BuildReportCorrelationKey_KeepsSameApprovalIdSeparateAcrossTenants()
    {
        var first = AgentAdminEndpoints.BuildReportCorrelationKey("tenant-a", "41260");
        var second = AgentAdminEndpoints.BuildReportCorrelationKey("tenant-b", "41260");

        first.Should().NotBe(second);
    }

'''
if marker not in text:
    raise SystemExit('test insertion marker not found')
text=text.replace(marker,insert+marker,1)
p.write_text(text,encoding='utf-8')
print('added authoritative report tests')
