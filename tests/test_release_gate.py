"""Negative cases for release inventory and publication policy, without writes."""
import unittest
from pathlib import Path
import runpy

# Resolve our reviewed sibling explicitly; isolated Python deliberately omits
# the script directory from sys.path.
gate = runpy.run_path(str(Path(__file__).with_name('validate_iac.py')))
Invalid = gate['Invalid']
category = gate['category']
publication_errors = gate['publication_errors']
resource_errors = gate['resource_errors']
yaml_docs = gate['yaml_docs']


class ReleaseGateTests(unittest.TestCase):
    def test_duplicate_keys_fail(self):
        with self.assertRaises(Invalid):
            yaml_docs('apiVersion: v1\nkind: Service\nkind: Secret\n')

    def test_workflow_on_is_a_string(self):
        self.assertIn('on', yaml_docs('on: {push: {}}\njobs: {}')[0])

    def test_explicit_yaml_merge_override_is_valid(self):
        data = yaml_docs('base: &base {a: 1, b: 2}\nvalue: {<<: *base, a: 3}')[0]
        self.assertEqual(data['value'], {'a': 3, 'b': 2})

    def test_unclassified_yaml_fails(self):
        with self.assertRaises(Invalid):
            category('unreviewed/install.yaml')

    def test_secret_payload_fails_but_reference_is_allowed(self):
        self.assertTrue(resource_errors({'kind': 'Secret', 'stringData': {'password': 'synthetic-test'}}))
        self.assertFalse(resource_errors({'kind': 'Deployment', 'spec': {'secretRef': {'name': 'external'}}}))

    def test_retired_ingress_fails(self):
        self.assertTrue(resource_errors({'kind': 'Ingress'}))
        self.assertFalse(resource_errors({'kind': 'HTTPRoute'}))

    def test_private_key_literal_is_rejected(self):
        marker = '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----'
        self.assertTrue(publication_errors(marker))


if __name__ == '__main__':
    unittest.main()
