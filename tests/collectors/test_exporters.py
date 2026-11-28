import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SUB = '22222222-2222-4222-8222-222222222222'
TENANT = '11111111-1111-4111-8111-111111111111'
FAKE_AZ = """#!/usr/bin/env python3
import json, sys
args=sys.argv[1:]
sub='22222222-2222-4222-8222-222222222222'
if args[:2]==['account','show']: data={'id':sub,'tenantId':'11111111-1111-4111-8111-111111111111','environmentName':'AzureUSGovernment'}
elif args[:2]==['cloud','show']: data={'name':'AzureUSGovernment','endpoints':{'resourceManager':'https://management.usgovcloudapi.net/','activeDirectoryResourceId':'https://management.core.usgovcloudapi.net/'}}
elif 'rest' in args:
    url=args[args.index('--url')+1]; method=args[args.index('--method')+1]
    assert url.startswith('https://management.usgovcloudapi.net/')
    assert args[args.index('--resource')+1]=='https://management.core.usgovcloudapi.net/'
    assert method=='GET' or (method=='POST' and ('/queryResults?' in url or '/ResourceGraph/' in url or '/Microsoft.ResourceGraph/' in url))
    if 'Microsoft.Security' in url or url.endswith('page=2') or 'policyAssignments/' in url:
        print('403 Forbidden',file=sys.stderr);sys.exit(1)
    if 'queryResults' in url: data={'value':[{'resourceId':'/subscriptions/'+sub,'timestamp':'2026-10-01T10:00:00Z','policyAssignmentId':'/providers/Microsoft.Management/managementGroups/g/providers/Microsoft.Authorization/policyAssignments/a'}],'@odata.nextLink':url.split('?')[0]+'?page=2'}
    elif 'ResourceGraph' in url: data={'data':[]}
    else: data={'value':[]}
else: data=[]
print(json.dumps(data))
"""
class ExportTest(unittest.TestCase):
    def check_export(self, script, run):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            fake = tmp / 'az'
            fake.write_text(FAKE_AZ)
            fake.chmod(0o755)
            env = dict(os.environ, PATH=str(tmp) + os.pathsep + os.environ['PATH'])
            proc = subprocess.run(run + [str(ROOT/script), '-s', SUB], cwd=tmp, env=env,
                                  capture_output=True, text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr[-500:])
            files = list(tmp.rglob('assessment-evidence.json'))
            self.assertEqual(len(files), 1, (proc.stderr + proc.stdout)[-800:])
            capture = json.loads(files[0].read_text())
            reads = {r['source']:r for r in capture['reads']}
            self.assertEqual(capture['tenantId'], TENANT)
            self.assertEqual(capture['cloud'], 'AzureUSGovernment')
            self.assertEqual(reads['policy']['status'], 'partial')
            self.assertEqual(reads['policy']['records'][0]['timestamp'], '2026-10-01T10:00:00Z')
            self.assertEqual(reads['assignments']['status'], 'denied')
            self.assertEqual(reads['defender']['status'], 'denied')
            self.assertEqual(reads['storage']['status'], 'complete')

    def test_bash(self):
        self.check_export('export-azure-data.sh', ['bash'])

    def test_powershell(self):
        self.check_export('export-azure-data.ps1', ['pwsh','-NoProfile','-File'])
