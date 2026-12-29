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
if __name__=='__main__': unittest.main()
