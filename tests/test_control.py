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
        for request in (None, [], {'action': 'shell', 'protocol': 'ssh'},
                        {'action': 'ensure_transport', 'protocol': 'ssh', 'command': 'id'},
                        {'action': 'ensure_transport'}):
            with self.assertRaises(ValueError), patch.object(control, 'ensure_transport') as ensure:
                control.dispatch(request)
            ensure.assert_not_called()

    def test_unrecognized_protocol_cannot_touch_system(self):
        for protocol in ('zero; id', '../../etc', 'wireguard', None):
            with self.assertRaises(ValueError), patch.object(control.m, 'load') as load:
                control.ensure_transport(protocol)
            load.assert_not_called()

    def test_ssh_starts_backend_without_restarting_connections(self):
        import operations
        with patch.object(operations, 'locked'), patch.object(control.m, 'load', return_value={'role': 'foreign'}), patch.object(control, 'metadata', return_value={'control_version': 1}), patch.object(control.m, 'run') as run:
            self.assertEqual(control.dispatch({'action': 'ensure_transport', 'protocol': 'ssh'}), {'control_version': 1})
        run.assert_called_once_with('systemctl', 'start', control.m.SERVICE, capture_output=True, timeout=15)


if __name__ == '__main__':
    unittest.main()
