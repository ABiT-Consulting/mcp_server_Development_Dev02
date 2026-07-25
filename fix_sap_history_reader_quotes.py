from pathlib import Path
p=Path(r'C:\Code\Kamran\SBODESK_Enter_Hafilat\sbodesk-sap-b1-enter-Hafilat\server\ProxyApi\SBODESK.Approvals\Readers\SqlSapApprovalsReader.cs')
raw=p.read_bytes().decode('utf-8')
nl='\r\n' if '\r\n' in raw else '\n'
text=raw.replace('\r\n','\n')
text=text.replace('''            var whereIndex = queryTemplate.LastIndexOf("
WHERE ", StringComparison.OrdinalIgnoreCase);
''','''            var whereIndex = queryTemplate.LastIndexOf("\\nWHERE ", StringComparison.OrdinalIgnoreCase);
''')
text=text.replace('''            var approvalIdColumn = isHana ? "T0."WddCode"" : "T0.[WddCode]";
''','''            var approvalIdColumn = isHana ? @"T0.""WddCode""" : "T0.[WddCode]";
''')
text=text.replace('''                var headerCreateDateColumn = isHana ? "T0."CreateDate"" : "T0.[CreateDate]";
''','''                var headerCreateDateColumn = isHana ? @"T0.""CreateDate""" : "T0.[CreateDate]";
''')
text=text.replace('''                    var headerUpdateDateColumn = isHana ? "T0."UpdateDate"" : "T0.[UpdateDate]";
''','''                    var headerUpdateDateColumn = isHana ? @"T0.""UpdateDate""" : "T0.[UpdateDate]";
''')
text=text.replace('''                    var stepUpdateDateColumn = isHana ? "T4."UpdateDate"" : "T4.[UpdateDate]";
''','''                    var stepUpdateDateColumn = isHana ? @"T4.""UpdateDate""" : "T4.[UpdateDate]";
''')
text=text.replace('''            command.CommandText = queryTemplate[..whereIndex] + "
WHERE (" + string.Join(" OR ", predicates) + ");";
''','''            command.CommandText = queryTemplate[..whereIndex] + "\\nWHERE (" + string.Join(" OR ", predicates) + ");";
''')
p.write_bytes(text.replace('\n',nl).encode('utf-8'))
print('fixed SAP history reader string quoting')
