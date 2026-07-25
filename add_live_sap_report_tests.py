from pathlib import Path
p=Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi.Tests\AgentAdminEndpointsTests.cs')
raw=p.read_bytes().decode('utf-8')
nl='\r\n' if '\r\n' in raw else '\n'
text=raw.replace('\r\n','\n')
insert='''
    [Fact]
    public void MergeLiveSapApprovalState_UsesActualMultiStageApproversAndStatuses()
    {
        var mirrored = new SapApprovalHeaderSnapshot
        {
            TenantId = "hfl",
            CompanyDb = "HFL",
            ApprovalRequestId = "30180",
            Status = SapApprovalStatus.Rejected,
            Steps =
            {
                new SapApprovalStepSnapshot
                {
                    StepCode = "CFO",
                    StepSeq = 4,
                    ApproverCode = "c20156.22",
                    ApproverName = "Mr Ammar Atiyah",
                    StepStatus = SapApprovalStatus.Rejected
                }
            }
        };
        var live = new SapApprovalReadModel
        {
            ApprovalRequestId = "30180",
            Status = SapApprovalStatus.Rejected,
            UpdateDate = new DateTime(2026, 7, 10, 11, 36, 0),
            Steps =
            {
                new SapApprovalStepReadModel
                {
                    StepCode = "CFO",
                    StepSeq = 4,
                    ApproverCode = "c20156.22",
                    ApproverName = "Mr Ammar Atiyah",
                    StepStatus = SapApprovalStatus.Approved,
                    UpdateDate = new DateTime(2026, 7, 10, 0, 22, 0)
                },
                new SapApprovalStepReadModel
                {
                    StepCode = "CEO",
                    StepSeq = 5,
                    ApproverCode = "c20156.16",
                    ApproverName = "Mr. Iyad",
                    StepStatus = SapApprovalStatus.Rejected,
                    UpdateDate = new DateTime(2026, 7, 10, 11, 36, 0)
                }
            }
        };

        var merged = AgentAdminEndpoints.MergeLiveSapApprovalState(
            new[] { mirrored },
            new[] { live },
            "hfl",
            "HFL");

        var result = merged.Should().ContainSingle().Subject;
        result.Status.Should().Be(SapApprovalStatus.Rejected);
        result.Steps.Should().HaveCount(2);
        result.Steps.Single(step => step.ApproverCode == "c20156.22").StepStatus
            .Should().Be(SapApprovalStatus.Approved);
        result.Steps.Single(step => step.ApproverCode == "c20156.16").StepStatus
            .Should().Be(SapApprovalStatus.Rejected);
    }

    [Fact]
    public void IsReportDecisionConfirmedBySnapshot_DoesNotAttributeOppositeDecisionToApprover()
    {
        AgentAdminEndpoints.IsReportDecisionConfirmedBySnapshot(
                SapApprovalStatus.Approved,
                ApprovalReplyConstants.Decisions.Reject)
            .Should()
            .BeFalse();
    }
'''
idx=text.rfind('\n}')
if idx<0: raise SystemExit('class close not found')
text=text[:idx]+insert+text[idx:]
p.write_bytes(text.replace('\n',nl).encode('utf-8'))
print('added live SAP report attribution tests')
