import unittest
from unittest.mock import patch
import lab
class Tests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(lab.normalize('https://github.com/flack0x/trendspyg.git'),'flack0x/trendspyg')
    def test_reject_unsafe(self):
        for v in ['https://evil.com/x/y','x/y;id','x/y/z','x/..','x/y?token=secret','x/y\ncmd']:
            with self.assertRaises(ValueError): lab.normalize(v)
    def test_custom_never_executes(self):
        with self.assertRaises(ValueError): lab.analyze('custom','a/b','smoke')
    @patch('lab.preflight',return_value={'archived':False,'source_dependency_scan':{'status':'FINDINGS'}})
    @patch('lab.python_smoke')
    def test_security_gate(self,smoke,preflight):
        self.assertEqual(lab.analyze('trendspyg',mode='smoke')['status'],'BLOCKED_SECURITY')
        smoke.assert_not_called()
    @patch('lab.preflight',side_effect=TimeoutError)
    def test_failure_is_not_success(self,preflight):
        self.assertEqual(lab.analyze('n8n')['status'],'INCOMPLETE')
    @patch('lab.request',return_value={'results':[{'vulns':[{'id':'TEST-1'}]}]})
    def test_osv(self,request):
        self.assertEqual(lab.osv([('PyPI','example','1.0')])['status'],'FINDINGS')
    def test_probe_syntax(self):
        for name, script in lab.FUNCTIONAL.items():
            compile(script, name, 'exec')
    def test_diagnostics(self):
        self.assertEqual(lab.diagnostic(124, ''),'TIMEOUT')
        self.assertEqual(lab.diagnostic(1, '429 too many requests'),'REGISTRY_RATE_LIMIT')
        self.assertEqual(lab.diagnostic(1, 'permission denied'),'FILESYSTEM_PERMISSION')
    @patch('lab.preflight',return_value={'archived':False,'source_dependency_scan':{'status':'UNAVAILABLE'}})
    @patch('lab.python_smoke')
    def test_scan_failure_blocks_execution(self,smoke,preflight):
        result=lab.analyze('trendspyg',mode='smoke')
        self.assertEqual(result['blocked_at'],'source_dependency_scan')
        smoke.assert_not_called()
    @patch('lab.preflight',return_value={'archived':False,'source_dependency_scan':{'status':'NOT_SCANNED'}})
    @patch('lab.image_smoke',side_effect=lab.StageError('image_vulnerability_scan',124,'TIMEOUT'))
    def test_stage_diagnostic_preserved(self,smoke,preflight):
        result=lab.analyze('n8n',mode='smoke')
        self.assertEqual(result['failed_stage'],'image_vulnerability_scan')
        self.assertEqual(result['diagnostic'],'TIMEOUT')
    @patch('lab.image_pull',return_value='example/image@sha256:'+'a'*64)
    @patch('lab.docker_run',return_value='{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-TEST"}]}]}')
    def test_image_findings_block_runtime(self,run,pull):
        result=lab.image_smoke(lab.PROJECTS['n8n'])
        self.assertEqual(result['status'],'BLOCKED_SECURITY')
        self.assertEqual(run.call_count,1)
    @patch('lab.image_pull',return_value='example/image@sha256:'+'a'*64)
    @patch('lab.docker_run',return_value='{"Results":[]}')
    def test_missing_image_scan_not_success(self,run,pull):
        with self.assertRaises(lab.StageError): lab.image_smoke(lab.PROJECTS['n8n'])
        self.assertEqual(run.call_count,1)
    @patch('lab.os.getuid',return_value=1001)
    @patch('lab.os.getgid',return_value=1001)
    @patch('lab.command',return_value=(0,'',''))
    @patch('lab.checked',return_value='ok')
    def test_scanner_uses_nonroot_cache_owner(self,checked,command,gid,uid):
        lab.docker_run('image',['--version'],cache='/scratch/test')
        self.assertIn('1001:1001',checked.call_args.args[0])
        self.assertIn('--cap-drop=ALL',checked.call_args.args[0])
    @patch('lab.urllib.request.urlopen',side_effect=lab.urllib.error.HTTPError('https://api.github.com',403,'Forbidden',{'X-RateLimit-Remaining':'0'},None))
    def test_http_diagnostics(self,request):
        with self.assertRaises(lab.StageError) as context:
            lab.request('https://api.github.com/repos/a/b')
        self.assertEqual(context.exception.hint,'HTTP_RATE_LIMIT')
        self.assertEqual(context.exception.stage,'github_api')
        self.assertEqual(request.call_count,1)
if __name__=='__main__': unittest.main()
