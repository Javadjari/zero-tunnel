"""Control-plane schema and protocol activation boundaries."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import control


class ControlBoundaries(unittest.TestCase):
    def test_only_transport_ensure_schema_is_accepted(self):
        for request in (None, [], {'action': 'shell', 'protocol': 'zero'},
                        {'action': 'ensure_transport', 'protocol': 'zero', 'command': 'id'},
                        {'action': 'ensure_transport'}):
            with self.assertRaises(ValueError), patch.object(control, 'ensure_transport') as ensure:
                control.dispatch(request)
            ensure.assert_not_called()

    def test_unrecognized_protocol_cannot_touch_system(self):
        for protocol in ('zero; id', '../../etc', 'wireguard', None):
            with self.assertRaises(ValueError), patch.object(control.m, 'load') as load:
                control.ensure_transport(protocol)
            load.assert_not_called()

    def test_zero_checks_role_without_restarting_existing_connections(self):
        import operations
        with patch.object(operations, 'locked'), patch.object(control.m, 'load', return_value={'role': 'foreign'}), patch.object(control, 'metadata', return_value={'control_version': 1}), patch.object(control.m, 'run') as run:
            self.assertEqual(control.dispatch({'action': 'ensure_transport', 'protocol': 'zero'}), {'control_version': 1})
        run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
