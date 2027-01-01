import copy,hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
from release_monitor.domain import policy_hash,identity,view
from release_monitor.verify import verify
from test_evidence import POL,snapshot

def verified_response(s,repo_id=None,digest=None):
 return [{'verificationResult':{'signature':{'certificate':{'sourceRepositoryIdentifier':str(s['repo_id']) if repo_id is None else repo_id}},'statement':{'predicateType':'https://slsa.dev/provenance/v1','subject':[{'digest':{'sha256':s['selected_asset']['digest'].split(':')[1] if digest is None else digest}}]}}}]
class ProofBindingTests(unittest.TestCase):
 def sample(self,tmp):
  f=Path(tmp)/'artifact';f.write_bytes(b'data');s=snapshot();s['policy_hash']=policy_hash(POL);s['selected_asset']['digest']='sha256:'+hashlib.sha256(b'data').hexdigest();return f,s
 def test_native_response_binding_matrix(self):
  with tempfile.TemporaryDirectory() as d:
   f,s=self.sample(d)
   for reply in ([{'verificationResult':{'verified':True}}],verified_response(s,repo_id='999'),verified_response(s,digest='e'*64)):
    with self.subTest(reply=reply):
     runner=Mock(side_effect=[Mock(returncode=0,stdout=json.dumps(reply)),Mock(stdout='gh version test')])
     with self.assertRaises(ValueError):verify(s,POL,f,runner)
   runner=Mock(side_effect=[Mock(returncode=0,stdout=json.dumps(verified_response(s))),Mock(stdout='gh version test')])
   proof=verify(s,POL,f,runner);self.assertEqual(proof['identity'],identity(s));self.assertEqual(proof['binding_version'],2);self.assertEqual(view(s,proof)['state'],'PASS')
 def test_policy_mismatch_rejected_before_native_verifier(self):
  with tempfile.TemporaryDirectory() as d:
   f,s=self.sample(d);changed=copy.deepcopy(POL);changed['branch']='other';runner=Mock(side_effect=[Mock(returncode=0,stdout=json.dumps(verified_response(s))),Mock(stdout='gh version test')])
   with self.assertRaises(ValueError):verify(s,changed,f,runner)
   runner.assert_not_called()
 def test_file_bound_rejects_before_native_verifier(self):
  with tempfile.TemporaryDirectory() as d:
   f,s=self.sample(d);runner=Mock()
   with patch('release_monitor.verify.LIMIT',3):
    with self.assertRaises(ValueError):verify(s,POL,f,runner)
   runner.assert_not_called()
 def test_legacy_proof_requires_fresh_binding(self):
  with tempfile.TemporaryDirectory() as d:
   _,s=self.sample(d);legacy={'identity':identity(s),'verified_at':s['observed_at'],'verifier':'gh'}
   self.assertEqual(view(s,legacy)['state'],'STALE')
if __name__=='__main__':unittest.main()
